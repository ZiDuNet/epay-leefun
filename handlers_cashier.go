package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net/http"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

type cashierView struct {
	TradeNo          string
	Money            string
	Name             string
	Type             string
	TypeText         string
	Status           string
	StatusText       string
	Mode             string
	CodeURL          string
	PayURL           string
	QRDataURI        template.URL
	ImageURL         string
	ErrorText        string
	ReturnURL        string
	CreatedAt        int64
	PaidAt           int64
	ClosedAt         int64
	ExpireAt         int64
	AutoReturn       bool
	PayScene         string
	PayButtonText    string
	PayTheme         string
	AlipayAppURL     string
	WeChatAlipayHint bool
	PayJSON          template.JS
}

const cashierChannelErrorMessage = "支付渠道异常，请更换渠道或联系客服"

func makeQRDataURI(content string) (string, error) {
	png, err := qrcode.Encode(content, qrcode.Medium, 256)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}

// effectiveCashierDisplay 决定三方易支付订单在收银台的展示方式。
// 只要上游返回了 payurl，就统一跳转上游页面，不接管其二维码；
// 历史订单即使之前按二维码模式派单，也会自动切换为跳转模式。
func effectiveCashierDisplay(o *Order) (mode, codeURL, payURL string) {
	mode, codeURL, payURL = o.Mode, o.CodeURL, o.PayURL
	if o.ChannelKind != KindEpay || o.Status != StatusPending {
		return mode, codeURL, payURL
	}
	if strings.TrimSpace(payURL) != "" {
		return ModeRedirect, codeURL, payURL
	}
	return mode, codeURL, payURL
}

// cashierDisplayName 返回收银台展示的商品名；订单尚未成功派单时也按商户映射规则预览渠道商品名。
func (a *App) cashierDisplayName(ctx context.Context, o *Order, settings Settings) string {
	if name := strings.TrimSpace(o.ChannelNameUsed); name != "" {
		return name
	}
	rules, _ := a.store.ListNameRules(ctx)
	channels, _ := a.channelsForType(ctx, o.Type)
	kind, channelID := "", ""
	if len(channels) > 0 {
		kind, channelID = channels[0].Kind, channels[0].ID
	}
	if res := ResolveProductName(rules, o.PID, o.Name, kind, channelID, o.TradeNo, o.Money(), settings.DefaultOrderName); strings.TrimSpace(res.Name) != "" {
		return res.Name
	}
	if name := strings.TrimSpace(o.Name); name != "" {
		return name
	}
	return strings.TrimSpace(settings.DefaultOrderName)
}

func (a *App) handleCashier(w http.ResponseWriter, r *http.Request) {
	tradeNo := strings.TrimSpace(r.PathValue("trade"))
	ctx := r.Context()
	scene := DetectSceneFromRequest(r)
	o, err := a.store.GetOrderByTradeNo(ctx, tradeNo)
	if err != nil {
		a.tpl.RenderError(w, http.StatusNotFound, "订单不存在", "请检查支付链接是否完整，或返回商户重新发起支付。", "", "")
		return
	}
	settings, _ := a.store.GetSettings(ctx)
	if o.Status == StatusPending && o.ExpireAt > 0 && time.Now().Unix() >= o.ExpireAt && settings.AutoClose {
		_, _ = a.CloseOrder(ctx, o.TradeNo, "expired")
		if fresh, gerr := a.store.GetOrderByTradeNo(ctx, o.TradeNo); gerr == nil {
			o = fresh
		}
	}
	needsDispatch := o.Status == StatusPending && (o.Mode == "" || (o.CodeURL == "" && o.PayURL == "" && o.PrepayID == ""))
	if needsDispatch {
		base := a.PublicBase(r)
		// 微信内浏览器：若存在已配置公众号 AppSecret 的微信直连渠道，先静默授权获取 openid，
		// 再回到收银台创建 JSAPI 订单。授权失败则带 oauth=failed 回落为长按二维码。
		if scene == SceneWeChat && o.Type == "wxpay" && strings.TrimSpace(o.OpenID) == "" && r.URL.Query().Get("oauth") != "failed" {
			if oauthCh, oerr := a.oauthChannelForWeChat(ctx); oerr == nil {
				if authURL, uerr := buildWechatOAuthURL(oauthCh.Config, base, o.TradeNo, oauthCh.ID); uerr == nil {
					http.Redirect(w, r, authURL, http.StatusFound)
					return
				}
			}
		}
		_, _ = a.EnsureDispatched(ctx, o, base, scene)
		if fresh, gerr := a.store.GetOrderByTradeNo(ctx, o.TradeNo); gerr == nil {
			o = fresh
		}
	}
	displayName := a.cashierDisplayName(ctx, o, settings)
	displayMode, displayCodeURL, displayPayURL := effectiveCashierDisplay(o)
	alipayAppURL := ""
	autoAlipayApp := false
	if o.Status == StatusPending && PayTypeBase(o.Type) == "alipay" &&
		(displayMode == ModeQRCode || displayMode == ModeImage) {
		if launch := AlipayAppLaunchURL(displayCodeURL); launch != "" {
			alipayAppURL = launch
			// 手机浏览器 / 支付宝内打开时尝试自动拉起支付宝 App；失败仍保留二维码和按钮。
			autoAlipayApp = scene == SceneMobile || scene == SceneAlipay
		}
	}
	v := cashierView{
		TradeNo:      o.TradeNo,
		Money:        o.Money(),
		Name:         displayName,
		Type:         o.Type,
		TypeText:     PayTypeText(o.Type),
		Status:       o.Status,
		StatusText:   o.StatusText(),
		Mode:         displayMode,
		CodeURL:      displayCodeURL,
		PayURL:       displayPayURL,
		CreatedAt:    o.CreatedAt,
		PaidAt:       o.PaidAt,
		ClosedAt:     o.ClosedAt,
		ExpireAt:     o.ExpireAt,
		PayScene:     scene,
		PayTheme:     PayTheme(o.Type),
		AlipayAppURL: alipayAppURL,
	}
	if o.Status == StatusPaid {
		v.ReturnURL = a.SignedReturnURL(ctx, o)
		v.AutoReturn = v.ReturnURL != "" && r.URL.Query().Get("stay") != "1"
	} else if o.Status == StatusClosed {
		v.ReturnURL = o.ReturnURL
	}
	if o.Status == StatusPending {
		switch displayMode {
		case ModeQRCode:
			if displayCodeURL == "" {
				v.ErrorText = cashierChannelErrorMessage
			} else if uri, qerr := makeQRDataURI(displayCodeURL); qerr != nil {
				v.ErrorText = cashierChannelErrorMessage
			} else {
				v.QRDataURI = template.URL(uri)
			}
		case ModeImage:
			v.ImageURL = displayCodeURL
			if v.ImageURL == "" {
				v.ErrorText = cashierChannelErrorMessage
			}
		case ModeRedirect, ModePage, ModeH5, ModeWap:
			if displayPayURL == "" {
				v.ErrorText = cashierChannelErrorMessage
			}
		case ModeJSAPI:
			if strings.TrimSpace(o.PrepayID) == "" {
				v.ErrorText = cashierChannelErrorMessage
			}
		default:
			// 上游/渠道的原始错误只记录在订单和后台日志中，收银台仅展示统一的友好提示。
			v.ErrorText = cashierChannelErrorMessage
		}
	}
	switch displayMode {
	case ModeH5:
		v.PayButtonText = "打开微信支付"
	case ModeWap:
		v.PayButtonText = "打开支付宝"
	case ModePage:
		v.PayButtonText = "前往支付宝支付"
	case ModeJSAPI:
		v.PayButtonText = "立即支付"
	case ModeRedirect:
		if PayTypeBase(o.Type) == "alipay" {
			v.PayButtonText = "打开支付宝"
		} else {
			v.PayButtonText = "前往支付"
		}
	default:
		v.PayButtonText = "前往支付"
	}
	// 微信内置浏览器会拦截支付宝链接与支付宝 App 跳转，此时不自动跳转，改为明确提示用户到浏览器打开。
	if o.Status == StatusPending && scene == SceneWeChat && PayTypeBase(o.Type) == "alipay" &&
		(o.ChannelKind == KindAlipay || o.ChannelKind == KindEpay) &&
		(displayMode == ModeWap || displayMode == ModePage || displayMode == ModeRedirect) {
		v.WeChatAlipayHint = true
	}
	var jsapiParams map[string]string
	if o.Status == StatusPending && displayMode == ModeJSAPI && v.ErrorText == "" {
		ch, cerr := a.store.GetChannel(ctx, o.ChannelID)
		if cerr != nil || ch.Kind != KindWechat {
			v.ErrorText = cashierChannelErrorMessage
		} else if params, perr := buildWechatJSAPIParams(ch.Config, o.PrepayID); perr != nil {
			v.ErrorText = cashierChannelErrorMessage
		} else {
			jsapiParams = params
		}
	}
	autoRedirect := o.Status == StatusPending && modeAutoRedirects(displayMode) && v.PayURL != "" && v.ErrorText == "" && !v.WeChatAlipayHint
	autoJSAPI := o.Status == StatusPending && displayMode == ModeJSAPI && len(jsapiParams) > 0 && v.ErrorText == ""
	payData := map[string]any{
		"trade_no":        o.TradeNo,
		"status":          o.Status,
		"mode":            displayMode,
		"pay_url":         v.PayURL,
		"expire_at":       o.ExpireAt,
		"status_url":      a.cfg.Path("/pay/" + o.TradeNo + "/status"),
		"return_url":      v.ReturnURL,
		"auto_redirect":   autoRedirect,
		"auto_jsapi":      autoJSAPI,
		"jsapi":           jsapiParams,
		"auto_return":     v.AutoReturn,
		"alipay_app_url":  alipayAppURL,
		"auto_alipay_app": autoAlipayApp,
	}
	v.PayJSON = jsonToJS(payData)
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Referrer-Policy", "no-referrer")
	a.tpl.RenderCashier(w, http.StatusOK, v)
}

// handleWeChatOAuth 处理公众号 snsapi_base 授权回调，保存 openid 后跳回收银台。
func (a *App) handleWeChatOAuth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tradeNo := strings.TrimSpace(r.PathValue("trade"))
	base := a.PublicBase(r)
	backURL := a.cashierURL(base, tradeNo)
	failRedirect := func(reason string, err error) {
		if err != nil {
			log.Printf("[wx-oauth] %s %s: %v", tradeNo, reason, err)
		}
		http.Redirect(w, r, backURL+"?oauth=failed", http.StatusFound)
	}
	o, err := a.store.GetOrderByTradeNo(ctx, tradeNo)
	if err != nil {
		a.tpl.RenderError(w, http.StatusNotFound, "订单不存在", "请返回商户重新发起支付。", "", "")
		return
	}
	if o.Status != StatusPending {
		http.Redirect(w, r, backURL, http.StatusFound)
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if code == "" {
		failRedirect("用户未同意授权", nil)
		return
	}
	channelID, ok := strings.CutPrefix(state, tradeNo+".")
	if !ok || channelID == "" || strings.Contains(channelID, ".") {
		a.tpl.RenderError(w, http.StatusBadRequest, "授权状态无效", "请返回收银台刷新后重试。", backURL, "返回收银台")
		return
	}
	ch, err := a.store.GetChannel(ctx, channelID)
	if err != nil || ch.Kind != KindWechat || strings.TrimSpace(ch.Config.MPSecret) == "" {
		failRedirect("公众号渠道不存在或未配置 AppSecret", err)
		return
	}
	openID, err := exchangeWechatOAuthCode(ctx, ch.Config, code)
	if err != nil {
		failRedirect("授权码换取 openid 失败", err)
		return
	}
	if err := a.store.SetOrderOpenID(ctx, tradeNo, openID, time.Now().Unix()); err != nil {
		failRedirect("保存 openid 失败", err)
		return
	}
	http.Redirect(w, r, backURL+"?oauth=1", http.StatusFound)
}

func (a *App) handlePayStatus(w http.ResponseWriter, r *http.Request) {
	tradeNo := strings.TrimSpace(r.PathValue("trade"))
	ctx := r.Context()
	o, err := a.store.GetOrderByTradeNo(ctx, tradeNo)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "status": "missing", "msg": "订单不存在"})
		return
	}
	settings, _ := a.store.GetSettings(ctx)
	if o.Status == StatusPending && o.ExpireAt > 0 && time.Now().Unix() >= o.ExpireAt && settings.AutoClose {
		_, _ = a.CloseOrder(ctx, o.TradeNo, "expired")
		if fresh, gerr := a.store.GetOrderByTradeNo(ctx, o.TradeNo); gerr == nil {
			o = fresh
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	switch o.Status {
	case StatusPaid:
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "status": o.Status, "trade_no": o.TradeNo, "money": o.Money(),
			"return_url": a.SignedReturnURL(ctx, o),
		})
	case StatusClosed:
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false, "status": o.Status, "trade_no": o.TradeNo, "money": o.Money(),
		})
	default:
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false, "status": o.Status, "trade_no": o.TradeNo, "money": o.Money(),
			"expire_at": o.ExpireAt,
		})
	}
}

func (a *App) handleProviderReturn(w http.ResponseWriter, r *http.Request) {
	tradeNo := strings.TrimSpace(r.URL.Query().Get("out_trade_no"))
	if tradeNo == "" {
		a.tpl.RenderError(w, http.StatusBadRequest, "返回参数缺失", "未找到订单号，请返回商户页面查看订单状态。", "", "")
		return
	}
	if _, err := a.store.GetOrderByTradeNo(r.Context(), tradeNo); err != nil {
		a.tpl.RenderError(w, http.StatusNotFound, "订单不存在", "请返回商户页面重新发起支付。", "", "")
		return
	}
	http.Redirect(w, r, a.cashierURL(a.PublicBase(r), tradeNo), http.StatusFound)
}

// ---------- 渠道异步回调 ----------

func (a *App) loadCallbackChannel(ctx context.Context, id, kind string) (*Channel, error) {
	ch, err := a.store.GetChannel(ctx, strings.TrimSpace(id))
	if err != nil {
		return nil, err
	}
	if ch.Kind != kind {
		return nil, errors.New("渠道类型不匹配")
	}
	return ch, nil
}

type callbackOutcome struct {
	replySuccess bool
	transient    bool
	err          error
}

// settleProviderPayment 统一处理渠道已验签的成功通知。
// replySuccess=true 表示应回复渠道成功（包括未知订单/重复回调）；transient=true 表示可让渠道稍后重试。
func (a *App) settleProviderPayment(ctx context.Context, ch *Channel, res *NotifyResult, paidBy string) callbackOutcome {
	if res == nil || !res.Paid {
		return callbackOutcome{replySuccess: true}
	}
	if strings.TrimSpace(res.OutTradeNo) == "" {
		return callbackOutcome{replySuccess: true, err: errors.New("回调缺少商户订单号")}
	}
	o, err := a.store.GetOrderByTradeNo(ctx, res.OutTradeNo)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return callbackOutcome{replySuccess: true, err: errors.New("回调订单不存在")}
		}
		return callbackOutcome{transient: true, err: err}
	}
	if o.ChannelID != ch.ID {
		a.addEvent(ctx, o.TradeNo, "callback_ignored", "忽略非当前渠道的支付回调", "订单当前渠道："+o.ChannelName+"，回调渠道："+ch.Name)
		return callbackOutcome{replySuccess: true, err: errors.New("回调渠道与订单渠道不一致")}
	}
	if res.AmountFen <= 0 || res.AmountFen != o.AmountFen {
		a.addEvent(ctx, o.TradeNo, "callback_ignored", "支付回调金额不一致", "订单金额："+o.Money()+"，回调金额："+FenToYuan(res.AmountFen))
		return callbackOutcome{replySuccess: true, err: errors.New("支付回调金额不一致")}
	}
	changed, _, err := a.ApplyPayment(ctx, o.TradeNo, res.AmountFen, res.UpstreamNo, paidBy)
	if err != nil {
		return callbackOutcome{transient: true, err: err}
	}
	if changed {
		log.Printf("[callback] %s 支付成功 by=%s upstream=%s", o.TradeNo, paidBy, res.UpstreamNo)
	}
	return callbackOutcome{replySuccess: true}
}

func wechatNotifyReply(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": msg})
}

func (a *App) handleWechatNotify(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	ch, err := a.loadCallbackChannel(ctx, id, KindWechat)
	if err != nil {
		log.Printf("[notify] 微信回调渠道无效 id=%s: %v", id, err)
		wechatNotifyReply(w, http.StatusBadRequest, "FAIL", "渠道不存在")
		return
	}
	body, err := readLimited(r.Body, maxProviderBodyBytes)
	if err != nil {
		wechatNotifyReply(w, http.StatusBadRequest, "FAIL", "读取请求体失败")
		return
	}
	res, err := parseWechatNotify(ch.Config, r.Header, body)
	if err != nil {
		log.Printf("[notify] 微信回调验签/解密失败 channel=%s: %v", ch.ID, err)
		wechatNotifyReply(w, http.StatusBadRequest, "FAIL", "验签失败")
		return
	}
	if !res.Paid {
		wechatNotifyReply(w, http.StatusOK, "SUCCESS", "忽略非成功状态")
		return
	}
	out := a.settleProviderPayment(ctx, ch, res, "wechat")
	if out.err != nil {
		log.Printf("[notify] 微信回调 channel=%s out_trade_no=%s: %v", ch.ID, res.OutTradeNo, out.err)
	}
	if out.transient {
		wechatNotifyReply(w, http.StatusInternalServerError, "FAIL", "处理失败，请稍后重试")
		return
	}
	wechatNotifyReply(w, http.StatusOK, "SUCCESS", "成功")
}

func (a *App) handleAlipayNotify(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	ch, err := a.loadCallbackChannel(ctx, id, KindAlipay)
	if err != nil {
		log.Printf("[notify] 支付宝回调渠道无效 id=%s: %v", id, err)
		http.Error(w, "failure", http.StatusBadRequest)
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	}
	res, err := parseAlipayNotify(ch.Config, r)
	if err != nil {
		log.Printf("[notify] 支付宝回调验签/解析失败 channel=%s: %v", ch.ID, err)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("failure"))
		return
	}
	if !res.Paid {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("success"))
		return
	}
	out := a.settleProviderPayment(ctx, ch, res, "alipay")
	if out.err != nil {
		log.Printf("[notify] 支付宝回调 channel=%s out_trade_no=%s: %v", ch.ID, res.OutTradeNo, out.err)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if out.transient {
		_, _ = w.Write([]byte("failure"))
		return
	}
	_, _ = w.Write([]byte("success"))
}

func (a *App) handleEpayNotify(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	ch, err := a.loadCallbackChannel(ctx, id, KindEpay)
	if err != nil {
		log.Printf("[notify] 三方易支付回调渠道无效 id=%s: %v", id, err)
		http.Error(w, "fail", http.StatusBadRequest)
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	}
	res, err := parseUpstreamNotify(ch.Config, r)
	if err != nil {
		log.Printf("[notify] 三方易支付回调验签/解析失败 channel=%s: %v", ch.ID, err)
		http.Error(w, "fail", http.StatusBadRequest)
		return
	}
	if !res.Paid {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("success"))
		return
	}
	out := a.settleProviderPayment(ctx, ch, res, "epay")
	if out.err != nil {
		log.Printf("[notify] 三方易支付回调 channel=%s out_trade_no=%s: %v", ch.ID, res.OutTradeNo, out.err)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if out.transient {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("fail"))
		return
	}
	_, _ = w.Write([]byte("success"))
}
