package main

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type alipayClient struct {
	cfg     ChannelConfig
	privKey *rsa.PrivateKey
	pubKey  *rsa.PublicKey
	gateway string
}

func newAlipayClient(cfg ChannelConfig) (*alipayClient, error) {
	cfg.AppID = strings.TrimSpace(cfg.AppID)
	cfg.PrivateKey = strings.TrimSpace(cfg.PrivateKey)
	cfg.PlatformPublicKey = strings.TrimSpace(cfg.PlatformPublicKey)
	cfg.AlipayGateway = strings.TrimSpace(cfg.AlipayGateway)
	cfg.AlipayMode = strings.ToLower(strings.TrimSpace(cfg.AlipayMode))

	if cfg.AppID == "" {
		return nil, errors.New("支付宝缺少 AppID")
	}
	priv, err := ParseRSAPrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("支付宝应用私钥无效: %w", err)
	}
	pub, err := ParseRSAPublicKey(cfg.PlatformPublicKey)
	if err != nil {
		return nil, fmt.Errorf("支付宝公钥无效: %w", err)
	}
	gateway := cfg.AlipayGateway
	if gateway == "" {
		gateway = defaultAlipayGateway
	}
	u, err := validateHTTPURL(gateway)
	if err != nil {
		return nil, fmt.Errorf("支付宝网关地址无效: %w", err)
	}
	if u.RawQuery != "" {
		return nil, errors.New("支付宝网关地址不能包含查询参数")
	}
	switch cfg.AlipayMode {
	case "", "auto", "precreate", "page", "wap":
	default:
		return nil, errors.New("支付宝下单模式只能是 auto、precreate、page 或 wap")
	}
	return &alipayClient{cfg: cfg, privKey: priv, pubKey: pub, gateway: u.String()}, nil
}

func (c *alipayClient) commonParams(method, notifyURL, returnURL string) map[string]string {
	p := map[string]string{
		"app_id":    c.cfg.AppID,
		"method":    method,
		"format":    "JSON",
		"charset":   "utf-8",
		"sign_type": "RSA2",
		"timestamp": time.Now().In(cstZone).Format("2006-01-02 15:04:05"),
		"version":   "1.0",
	}
	if notifyURL != "" {
		p["notify_url"] = notifyURL
	}
	if returnURL != "" {
		p["return_url"] = returnURL
	}
	return p
}

func (c *alipayClient) call(ctx context.Context, method string, biz any, notifyURL, returnURL string) (map[string]any, error) {
	bizRaw, err := json.Marshal(biz)
	if err != nil {
		return nil, err
	}
	params := c.commonParams(method, notifyURL, returnURL)
	params["biz_content"] = string(bizRaw)
	sign, err := RSASignSHA256Base64(c.privKey, AlipayRequestSignContent(params))
	if err != nil {
		return nil, err
	}
	params["sign"] = sign

	form := url.Values{}
	for k, v := range params {
		form.Set(k, v)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.gateway, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=utf-8")
	resp, err := providerHTTPClient.Do(req)
	if err != nil {
		return nil, errors.New(describeHTTPError(err))
	}
	defer resp.Body.Close()
	raw, err := readLimited(resp.Body, maxProviderBodyBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("支付宝接口 HTTP %d: %s", resp.StatusCode, cleanProviderMessage(string(raw)))
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("支付宝响应无法解析: %s", cleanProviderMessage(string(raw)))
	}
	nodeKey := strings.ReplaceAll(method, ".", "_") + "_response"
	nodeRaw, ok := envelope[nodeKey]
	if !ok || len(nodeRaw) == 0 {
		if errRaw, ok := envelope["error_response"]; ok {
			return nil, parseAlipayError(errRaw)
		}
		return nil, fmt.Errorf("支付宝响应缺少 %s", nodeKey)
	}
	var node struct {
		Code    string `json:"code"`
		Msg     string `json:"msg"`
		SubCode string `json:"sub_code"`
		SubMsg  string `json:"sub_msg"`
	}
	if err := json.Unmarshal(nodeRaw, &node); err != nil {
		return nil, fmt.Errorf("支付宝响应节点解析失败: %w", err)
	}
	if node.Code != "10000" {
		return nil, alipayNodeError(method, node.Code, node.Msg, node.SubCode, node.SubMsg)
	}
	var respSign string
	if rawSign, ok := envelope["sign"]; ok {
		_ = json.Unmarshal(rawSign, &respSign)
	}
	if strings.TrimSpace(respSign) == "" {
		return nil, errors.New("支付宝响应缺少签名")
	}
	if err := RSAVerifySHA256Base64(c.pubKey, string(nodeRaw), respSign); err != nil {
		return nil, fmt.Errorf("支付宝响应验签失败: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(nodeRaw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func parseAlipayError(raw json.RawMessage) error {
	var node struct {
		Code    string `json:"code"`
		Msg     string `json:"msg"`
		SubCode string `json:"sub_code"`
		SubMsg  string `json:"sub_msg"`
	}
	if err := json.Unmarshal(raw, &node); err != nil {
		return errors.New("支付宝返回未知错误")
	}
	return alipayNodeError("gateway", node.Code, node.Msg, node.SubCode, node.SubMsg)
}

func alipayNodeError(method, code, msg, subCode, subMsg string) error {
	parts := []string{}
	if code != "" || msg != "" {
		parts = append(parts, strings.TrimSpace(code+" "+msg))
	}
	if subCode != "" || subMsg != "" {
		parts = append(parts, strings.TrimSpace(subCode+" "+subMsg))
	}
	return fmt.Errorf("支付宝 %s 失败: %s", method, cleanProviderMessage(strings.Join(parts, " | ")))
}

func dispatchAlipay(ctx context.Context, cfg ChannelConfig, order *Order, subject, baseURL string) (*DispatchResult, error) {
	client, err := newAlipayClient(cfg)
	if err != nil {
		return nil, err
	}
	notifyURL := publicURL(baseURL, "/notify/alipay/"+order.ChannelID)
	returnURL := publicURL(baseURL, "/return/alipay/"+order.ChannelID)
	mode := client.cfg.AlipayMode
	if mode == "" {
		mode = "auto"
	}
	timeExpire := time.Unix(order.ExpireAt, 0).In(cstZone).Format("2006-01-02 15:04:05")
	scene := NormalizeScene(order.PayScene)

	if mode == "precreate" {
		qr, err := precreateAlipay(ctx, client, order, subject, timeExpire, notifyURL)
		if err != nil {
			return nil, err
		}
		return &DispatchResult{Mode: ModeQRCode, CodeURL: qr}, nil
	}
	if mode == "wap" {
		wapURL, err := wapPayAlipay(client, order, subject, timeExpire, notifyURL, returnURL, baseURL)
		if err != nil {
			return nil, err
		}
		return &DispatchResult{Mode: ModeWap, PayURL: wapURL}, nil
	}
	if mode == "page" {
		pageURL, err := pagePayAlipay(client, order, subject, timeExpire, notifyURL, returnURL)
		if err != nil {
			return nil, err
		}
		return &DispatchResult{Mode: ModePage, PayURL: pageURL}, nil
	}

	// auto：手机浏览器 / 支付宝内浏览器 / 微信内浏览器使用手机网站支付自动拉起支付宝；
	// 电脑端保持当面付扫码，无权限时回落电脑网站支付。
	if scene == SceneMobile || scene == SceneAlipay || scene == SceneWeChat {
		wapURL, err := wapPayAlipay(client, order, subject, timeExpire, notifyURL, returnURL, baseURL)
		if err != nil {
			return nil, err
		}
		return &DispatchResult{Mode: ModeWap, PayURL: wapURL}, nil
	}
	qr, qrErr := precreateAlipay(ctx, client, order, subject, timeExpire, notifyURL)
	if qrErr == nil {
		return &DispatchResult{Mode: ModeQRCode, CodeURL: qr}, nil
	}
	if !isAlipayPermissionError(qrErr) {
		return nil, qrErr
	}
	pageURL, err := pagePayAlipay(client, order, subject, timeExpire, notifyURL, returnURL)
	if err != nil {
		return nil, err
	}
	return &DispatchResult{Mode: ModePage, PayURL: pageURL}, nil
}

func precreateAlipay(ctx context.Context, client *alipayClient, order *Order, subject, timeExpire, notifyURL string) (string, error) {
	out, err := client.call(ctx, "alipay.trade.precreate", map[string]any{
		"out_trade_no": order.TradeNo,
		"total_amount": order.Money(),
		"subject":      subject,
		"time_expire":  timeExpire,
	}, notifyURL, "")
	if err != nil {
		return "", err
	}
	qr, _ := out["qr_code"].(string)
	if strings.TrimSpace(qr) == "" {
		return "", errors.New("支付宝当面付未返回 qr_code")
	}
	return qr, nil
}

func alipaySignedRedirectURL(client *alipayClient, method string, biz map[string]any, notifyURL, returnURL string) (string, error) {
	bizRaw, err := json.Marshal(biz)
	if err != nil {
		return "", err
	}
	params := client.commonParams(method, notifyURL, returnURL)
	params["biz_content"] = string(bizRaw)
	sign, err := RSASignSHA256Base64(client.privKey, AlipayRequestSignContent(params))
	if err != nil {
		return "", err
	}
	params["sign"] = sign
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	q := url.Values{}
	for _, k := range keys {
		q.Set(k, params[k])
	}
	return client.gateway + "?" + q.Encode(), nil
}

func pagePayAlipay(client *alipayClient, order *Order, subject, timeExpire, notifyURL, returnURL string) (string, error) {
	return alipaySignedRedirectURL(client, "alipay.trade.page.pay", map[string]any{
		"out_trade_no": order.TradeNo,
		"total_amount": order.Money(),
		"subject":      subject,
		"product_code": "FAST_INSTANT_TRADE_PAY",
		"time_expire":  timeExpire,
	}, notifyURL, returnURL)
}

func wapPayAlipay(client *alipayClient, order *Order, subject, timeExpire, notifyURL, returnURL, baseURL string) (string, error) {
	return alipaySignedRedirectURL(client, "alipay.trade.wap.pay", map[string]any{
		"out_trade_no": order.TradeNo,
		"total_amount": order.Money(),
		"subject":      subject,
		"product_code": "QUICK_WAP_WAY",
		"time_expire":  timeExpire,
		"quit_url":     publicURL(baseURL, "/pay/"+order.TradeNo),
	}, notifyURL, returnURL)
}

func queryAlipay(ctx context.Context, cfg ChannelConfig, order *Order) (*QueryResult, error) {
	client, err := newAlipayClient(cfg)
	if err != nil {
		return nil, err
	}
	out, err := client.call(ctx, "alipay.trade.query", map[string]any{"out_trade_no": order.TradeNo}, "", "")
	if err != nil {
		return nil, err
	}
	status, _ := out["trade_status"].(string)
	tradeNo, _ := out["trade_no"].(string)
	res := &QueryResult{UpstreamNo: tradeNo}
	if amountStr, ok := out["total_amount"].(string); ok && strings.TrimSpace(amountStr) != "" {
		if fen, err := ParseAmountToFen(amountStr); err == nil {
			res.AmountFen = fen
		}
	}
	switch status {
	case "TRADE_SUCCESS", "TRADE_FINISHED":
		res.Paid = true
	case "TRADE_CLOSED":
		res.Closed = true
	}
	return res, nil
}

func closeAlipay(ctx context.Context, cfg ChannelConfig, order *Order) error {
	client, err := newAlipayClient(cfg)
	if err != nil {
		return err
	}
	_, err = client.call(ctx, "alipay.trade.close", map[string]any{"out_trade_no": order.TradeNo}, "", "")
	return err
}

func parseAlipayNotify(cfg ChannelConfig, r *http.Request) (*NotifyResult, error) {
	client, err := newAlipayClient(cfg)
	if err != nil {
		return nil, err
	}
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("解析支付宝回调表单失败: %w", err)
	}
	params := make(map[string]string, len(r.PostForm))
	for k := range r.PostForm {
		params[k] = r.PostForm.Get(k)
	}
	if len(params) == 0 {
		return nil, errors.New("支付宝回调参数为空")
	}
	if !strings.EqualFold(strings.TrimSpace(params["sign_type"]), "RSA2") {
		return nil, errors.New("支付宝回调 sign_type 不是 RSA2")
	}
	if strings.TrimSpace(params["sign"]) == "" {
		return nil, errors.New("支付宝回调缺少签名")
	}
	if err := RSAVerifySHA256Base64(client.pubKey, AlipayNotifySignContent(params), params["sign"]); err != nil {
		return nil, fmt.Errorf("支付宝回调验签失败: %w", err)
	}
	appID := strings.TrimSpace(params["app_id"])
	if appID == "" || appID != client.cfg.AppID {
		return nil, errors.New("支付宝回调 app_id 不匹配")
	}
	status := strings.TrimSpace(params["trade_status"])
	paid := status == "TRADE_SUCCESS" || status == "TRADE_FINISHED"
	amountFen := int64(0)
	if strings.TrimSpace(params["total_amount"]) != "" {
		fen, err := ParseAmountToFen(params["total_amount"])
		if err != nil {
			return nil, fmt.Errorf("支付宝回调金额无效: %w", err)
		}
		amountFen = fen
	}
	if paid && strings.TrimSpace(params["trade_no"]) == "" {
		return nil, errors.New("支付宝回调缺少交易号")
	}
	if paid && amountFen <= 0 {
		return nil, errors.New("支付宝回调缺少有效金额")
	}
	return &NotifyResult{
		OutTradeNo: strings.TrimSpace(params["out_trade_no"]),
		UpstreamNo: strings.TrimSpace(params["trade_no"]),
		AmountFen:  amountFen,
		Paid:       paid,
	}, nil
}

func isAlipayPermissionError(err error) bool {
	if err == nil {
		return false
	}
	m := strings.ToUpper(err.Error())
	for _, k := range []string{
		"ACCESS_FORBIDDEN", "INSUFFICIENT", "PERMISSION", "NOT_ONLINE",
		"ACQ.TRADE_NOT_ALLOWED", "ISV.INVALID-APP-AUTH",
	} {
		if strings.Contains(m, k) {
			return true
		}
	}
	return false
}
