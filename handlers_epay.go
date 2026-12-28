package main

import (
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxFormBytes = 1 << 20

func readFormParams(w http.ResponseWriter, r *http.Request) (map[string]string, error) {
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	}
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("解析请求参数失败: %w", err)
	}
	out := make(map[string]string, len(r.Form))
	for k := range r.Form {
		out[k] = r.Form.Get(k)
	}
	return out, nil
}

func (a *App) verifyEpayOrderRequest(r *http.Request, w http.ResponseWriter) (map[string]string, *Merchant, error) {
	params, err := readFormParams(w, r)
	if err != nil {
		return nil, nil, err
	}
	pid := strings.TrimSpace(params["pid"])
	if pid == "" {
		return params, nil, errors.New("缺少商户号 pid")
	}
	m, err := a.store.GetMerchant(r.Context(), pid)
	if err != nil || !m.Enabled {
		return params, nil, errors.New("商户不存在或已停用")
	}
	if err := VerifyMerchantRequest(params, m); err != nil {
		return params, m, err
	}
	if err := validateMerchantRequestDomain(m, r, params); err != nil {
		return params, m, err
	}
	return params, m, nil
}

func orderInputFromParams(params map[string]string, r *http.Request, source string) CreateOrderInput {
	ip := strings.TrimSpace(params["clientip"])
	if ip == "" {
		ip = clientIP(r)
	}
	return CreateOrderInput{
		Pid:        strings.TrimSpace(params["pid"]),
		Type:       params["type"],
		OutTradeNo: params["out_trade_no"],
		Name:       params["name"],
		Money:      params["money"],
		NotifyURL:  params["notify_url"],
		ReturnURL:  params["return_url"],
		ClientIP:   ip,
		Device:     params["device"],
		Source:     source,
	}
}

func (a *App) cashierURL(base, tradeNo string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base != "" {
		return base + "/pay/" + tradeNo
	}
	return a.cfg.Path("/pay/" + tradeNo)
}

func (a *App) handleSubmit(w http.ResponseWriter, r *http.Request) {
	params, merchant, err := a.verifyEpayOrderRequest(r, w)
	if err != nil {
		log.Printf("[epay] submit 校验失败 pid=%s out_trade_no=%s: %v", params["pid"], params["out_trade_no"], err)
		renderProtocolError(w, http.StatusBadRequest, err.Error())
		return
	}
	o, _, err := a.CreateOrder(r.Context(), orderInputFromParams(params, r, "submit"), merchant)
	if err != nil {
		renderProtocolError(w, http.StatusBadRequest, err.Error())
		return
	}
	base := a.PublicBase(r)
	// submit 只负责创建订单并跳转收银台；真正派单在收银台打开时按付款人浏览器场景执行，
	// 这样手机端 / 微信内 / 电脑端可以自动选择 H5、JSAPI 或扫码支付。
	http.Redirect(w, r, a.cashierURL(base, o.TradeNo), http.StatusFound)
}

func (a *App) handleMapi(w http.ResponseWriter, r *http.Request) {
	params, merchant, err := a.verifyEpayOrderRequest(r, w)
	if err != nil {
		log.Printf("[epay] mapi 校验失败 pid=%s out_trade_no=%s: %v", params["pid"], params["out_trade_no"], err)
		writeJSON(w, http.StatusOK, map[string]any{"code": -1, "msg": err.Error()})
		return
	}
	o, _, err := a.CreateOrder(r.Context(), orderInputFromParams(params, r, "mapi"), merchant)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"code": -1, "msg": err.Error()})
		return
	}
	base := a.PublicBase(r)
	scene := SceneForMapi(params["device"], r)
	if _, derr := a.EnsureDispatched(r.Context(), o, base, scene); derr != nil {
		log.Printf("[epay] mapi 派单失败 %s: %v", o.TradeNo, derr)
	}
	cur, gerr := a.store.GetOrderByTradeNo(r.Context(), o.TradeNo)
	if gerr != nil {
		cur = o
	}
	qrcode := ""
	if cur.Mode == ModeQRCode {
		qrcode = cur.CodeURL
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":         1,
		"msg":          "success",
		"trade_no":     cur.TradeNo,
		"out_trade_no": cur.OutTradeNo,
		"type":         cur.Type,
		"name":         cur.Name,
		"money":        cur.Money(),
		"payurl":       a.cashierURL(base, cur.TradeNo),
		"qrcode":       qrcode,
		"mode":         cur.Mode,
		"scene":        scene,
	})
}

func (a *App) handleAPI(w http.ResponseWriter, r *http.Request) {
	params, err := readFormParams(w, r)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"code": -1, "msg": err.Error()})
		return
	}
	fail := func(msg string) {
		writeJSON(w, http.StatusOK, map[string]any{"code": -1, "msg": msg})
	}
	pid := strings.TrimSpace(params["pid"])
	if pid == "" {
		fail("缺少商户号 pid")
		return
	}
	m, err := a.store.GetMerchant(r.Context(), pid)
	if err != nil {
		fail("商户不存在")
		return
	}
	if m.IsRSA() {
		if err := VerifyMerchantRequest(params, m); err != nil {
			fail(err.Error())
			return
		}
	} else {
		if key := params["key"]; key != "" {
			if !SecureEqual(key, m.Secret) {
				fail("密钥校验失败")
				return
			}
		} else if !EpayVerify(params, m.Secret) {
			fail("密钥校验失败")
			return
		}
	}
	if err := validateMerchantRequestDomain(m, r, nil); err != nil {
		fail(err.Error())
		return
	}
	act := strings.ToLower(strings.TrimSpace(params["act"]))
	if act == "" {
		act = "order"
	}
	if act != "order" {
		fail("不支持的操作: " + act)
		return
	}
	ctx := r.Context()
	var o *Order
	if tradeNo := strings.TrimSpace(params["trade_no"]); tradeNo != "" {
		o, err = a.store.GetOrderByTradeNo(ctx, tradeNo)
		if err == nil && o.PID != pid {
			o, err = nil, ErrNotFound
		}
	} else if out := strings.TrimSpace(params["out_trade_no"]); out != "" {
		o, err = a.store.GetLatestOrderByOut(ctx, pid, out)
	} else {
		fail("缺少订单号 trade_no 或 out_trade_no")
		return
	}
	if err != nil || o == nil {
		fail("订单不存在")
		return
	}
	status := 0
	if o.Status == StatusPaid {
		status = 1
	}
	resp := map[string]any{
		"code":         1,
		"msg":          "success",
		"trade_no":     o.TradeNo,
		"out_trade_no": o.OutTradeNo,
		"type":         o.Type,
		"name":         o.Name,
		"money":        o.Money(),
		"status":       status,
		"addtime":      time.Unix(o.CreatedAt, 0).Format("2006-01-02 15:04:05"),
	}
	if o.Status == StatusPaid && o.PaidAt > 0 {
		resp["endtime"] = time.Unix(o.PaidAt, 0).Format("2006-01-02 15:04:05")
	}
	if m.IsRSA() {
		privateKey, err := a.platformRSAPrivateKey(ctx)
		if err != nil {
			fail("平台 RSA 私钥不可用")
			return
		}
		now := time.Now().Unix()
		signFields := make(map[string]string, len(resp)+3)
		for k, v := range resp {
			signFields[k] = fmt.Sprint(v)
		}
		signFields["code"] = "0"
		signFields["timestamp"] = strconv.FormatInt(now, 10)
		if err := EpayRSASignParams(signFields, privateKey, true); err != nil {
			fail("签名查询响应失败")
			return
		}
		resp["code"] = 0
		resp["timestamp"] = now
		resp["sign_type"] = "RSA"
		resp["sign"] = signFields["sign"]
	}
	writeJSON(w, http.StatusOK, resp)
}

func renderProtocolError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	safe := template.HTMLEscapeString(msg)
	_, _ = w.Write([]byte(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>下单失败</title>
<style>body{margin:0;background:#f5f7fb;color:#0f172a;font:15px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}.box{max-width:520px;margin:12vh auto;padding:28px;background:#fff;border:1px solid #e5e9f0;border-radius:16px;box-shadow:0 12px 32px rgba(15,23,42,.06)}h1{margin:0 0 8px;font-size:18px;color:#b91c1c}p{margin:0;color:#475569;word-break:break-word}.tip{margin-top:16px;font-size:13px;color:#94a3b8}</style></head><body><div class="box"><h1>下单失败</h1><p>` + safe + `</p><div class="tip">请返回商户页面检查参数或稍后重试。</div></div></body></html>`))
}
