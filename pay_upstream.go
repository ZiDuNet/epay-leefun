package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func validateUpstreamConfig(cfg ChannelConfig) error {
	if _, err := normalizeUpstreamGateway(cfg.GatewayURL); err != nil {
		return fmt.Errorf("三方易支付网关无效: %w", err)
	}
	if strings.TrimSpace(cfg.PID) == "" {
		return errors.New("三方易支付缺少商户 PID")
	}
	if strings.TrimSpace(cfg.Key) == "" {
		return errors.New("三方易支付缺少商户密钥")
	}
	return nil
}

func normalizeUpstreamGateway(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("网关地址为空")
	}
	u, err := validateHTTPURL(raw)
	if err != nil {
		return "", err
	}
	if u.RawQuery != "" {
		return "", errors.New("网关地址不能包含查询参数")
	}
	path := strings.TrimRight(u.Path, "/")
	for _, suffix := range []string{"/mapi.php", "/api.php", "/submit.php"} {
		if strings.HasSuffix(strings.ToLower(path), suffix) {
			path = strings.TrimRight(path[:len(path)-len(suffix)], "/")
			break
		}
	}
	u.Path = path
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func isImageURL(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(low, "data:image/") {
		return true
	}
	u, err := url.Parse(low)
	if err != nil {
		return false
	}
	path := u.Path
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg"} {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

type upstreamMapiResp struct {
	Code      json.RawMessage `json:"code"`
	Msg       string          `json:"msg"`
	TradeNo   string          `json:"trade_no"`
	PayURL    string          `json:"payurl"`
	PayURLAlt string          `json:"pay_url"`
	URL       string          `json:"url"`
	QRCode    string          `json:"qrcode"`
}

func flexInt(raw json.RawMessage) int {
	s := strings.TrimSpace(string(raw))
	s = strings.Trim(s, `"`)
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		return 0
	}
	return n
}

func dispatchUpstream(ctx context.Context, ch Channel, order *Order, subject, baseURL string) (*DispatchResult, error) {
	cfg := ch.Config
	gateway, err := normalizeUpstreamGateway(cfg.GatewayURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.PID) == "" || strings.TrimSpace(cfg.Key) == "" {
		return nil, errors.New("三方易支付 PID 或密钥未配置")
	}
	params := map[string]string{
		"pid":          strings.TrimSpace(cfg.PID),
		"type":         ch.UpstreamPayType(order.Type),
		"out_trade_no": order.TradeNo,
		"notify_url":   publicURL(baseURL, "/notify/epay/"+ch.ID),
		"return_url":   publicURL(baseURL, "/return/epay/"+ch.ID),
		"name":         subject,
		"money":        order.Money(),
		"sign_type":    "MD5",
	}
	if order.ClientIP != "" {
		params["clientip"] = order.ClientIP
	}
	if order.Device != "" {
		params["device"] = order.Device
	}
	params["sign"] = EpaySign(params, cfg.Key)

	form := url.Values{}
	for k, v := range params {
		form.Set(k, v)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gateway+"/mapi.php", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := providerHTTPClient.Do(req)
	if err != nil {
		return nil, errors.New("上游下单" + describeHTTPError(err))
	}
	defer resp.Body.Close()
	raw, err := readLimited(resp.Body, maxProviderBodyBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("上游下单 HTTP %d: %s", resp.StatusCode, cleanProviderMessage(string(raw)))
	}
	var out upstreamMapiResp
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("上游下单响应不是合法 JSON: %s", cleanProviderMessage(string(raw)))
	}
	code := flexInt(out.Code)
	if code != 1 {
		msg := strings.TrimSpace(out.Msg)
		if msg == "" {
			msg = "未知错误"
		}
		return nil, fmt.Errorf("上游下单失败 (code=%d): %s", code, cleanProviderMessage(msg))
	}
	qr := strings.TrimSpace(out.QRCode)
	payURL := firstNonEmpty(out.PayURL, out.PayURLAlt, out.URL)
	payURL = resolveUpstreamPayURL(gateway, payURL)
	res := &DispatchResult{UpstreamTradeNo: strings.TrimSpace(out.TradeNo)}
	// 三方易支付返回了 payurl 时统一跳转上游页面，不接管其二维码。
	// 若上游只返回了支付宝二维码内容（如 https://qr.alipay.com/... 或 alipays://），
	// 也直接跳转到支付宝的二维码链接，避免在本网关渲染二维码。
	if payURL != "" {
		res.Mode = ModeRedirect
		res.PayURL = payURL
		res.CodeURL = qr
		return res, nil
	}
	if redirect := UpstreamAlipayQRCodeURL(qr, order.Type); redirect != "" {
		res.Mode = ModeRedirect
		res.PayURL = redirect
		res.CodeURL = qr
		return res, nil
	}
	// 部分三方易支付平台把收银台页面地址直接放在 qrcode 字段（如 https://平台/pay/jspay/{单号}/）。
	// 这种链接直接跳转上游页面，不能在本地生成二维码接管。
	if redirect := upstreamQRPageURL(qr); redirect != "" {
		res.Mode = ModeRedirect
		res.PayURL = redirect
		res.CodeURL = qr
		return res, nil
	}
	if qr != "" {
		res.CodeURL = qr
		if isImageURL(qr) {
			res.Mode = ModeImage
		} else {
			res.Mode = ModeQRCode
		}
		return res, nil
	}
	return nil, errors.New("上游下单成功但未返回 qrcode 或 payurl")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// resolveUpstreamPayURL 把上游返回的相对跳转地址补全为绝对地址。
func resolveUpstreamPayURL(gateway, payURL string) string {
	payURL = strings.TrimSpace(payURL)
	if payURL == "" {
		return ""
	}
	u, err := url.Parse(payURL)
	if err != nil || u.IsAbs() {
		return payURL
	}
	base, err := url.Parse(strings.TrimSpace(gateway))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return payURL
	}
	return base.ResolveReference(u).String()
}

// UpstreamAlipayQRCodeURL 返回支付宝二维码内容对应的可跳转地址；非支付宝或不可直接访问时返回空。
// upstreamQRPageURL 判断上游 qrcode 字段是否为可直接打开的收银台页面地址。
// 普通二维码内容（weixin:// 等自定义 scheme）或图片地址返回空。
func upstreamQRPageURL(qr string) string {
	qr = strings.TrimSpace(qr)
	if qr == "" || isImageURL(qr) {
		return ""
	}
	u, err := url.Parse(qr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return ""
	}
	return qr
}

func UpstreamAlipayQRCodeURL(qr, payType string) string {
	if PayTypeBase(payType) != "alipay" {
		return ""
	}
	qr = strings.TrimSpace(qr)
	if qr == "" || isImageURL(qr) {
		return ""
	}
	lower := strings.ToLower(qr)
	if strings.HasPrefix(lower, "alipays://") {
		return qr
	}
	u, err := url.Parse(qr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "alipay.com" || strings.HasSuffix(host, ".alipay.com") {
		return qr
	}
	return ""
}

func queryUpstream(ctx context.Context, cfg ChannelConfig, order *Order) (*QueryResult, error) {
	gateway, err := normalizeUpstreamGateway(cfg.GatewayURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.PID) == "" || strings.TrimSpace(cfg.Key) == "" {
		return nil, errors.New("三方易支付 PID 或密钥未配置")
	}
	q := url.Values{}
	q.Set("act", "order")
	q.Set("pid", strings.TrimSpace(cfg.PID))
	q.Set("key", cfg.Key)
	q.Set("out_trade_no", order.TradeNo)
	target := gateway + "/api.php?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errors.New("构造上游查单请求失败")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := providerHTTPClient.Do(req)
	if err != nil {
		return nil, errors.New("上游查单" + describeHTTPError(err))
	}
	defer resp.Body.Close()
	raw, err := readLimited(resp.Body, maxProviderBodyBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("上游查单 HTTP %d", resp.StatusCode)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var body map[string]any
	if err := dec.Decode(&body); err != nil {
		return nil, fmt.Errorf("上游查单响应不是合法 JSON: %s", cleanProviderMessage(string(raw)))
	}
	params := map[string]string{}
	for k, v := range body {
		if s, ok := jsonValueString(v); ok {
			params[k] = s
		}
	}
	// 查单请求已携带商户密钥并通过 HTTPS 发出；部分易支付平台的响应签名
	// 规则与请求不完全一致，因此这里不以响应签名作为入账依据。
	// 查单返回的已支付状态在核对金额后可用于补单，异步回调始终严格验签。
	code := 0
	if v, ok := body["code"]; ok {
		code = flexInt(json.RawMessage(fmt.Sprint(v)))
	}
	if code != 1 {
		msg := strings.TrimSpace(params["msg"])
		if msg == "" {
			msg = "未知错误"
		}
		return nil, fmt.Errorf("上游查单失败 (code=%d): %s", code, cleanProviderMessage(msg))
	}
	if outNo := strings.TrimSpace(params["out_trade_no"]); outNo != "" && outNo != order.TradeNo {
		return nil, errors.New("上游查单返回的商户单号不匹配")
	}
	res := &QueryResult{UpstreamNo: strings.TrimSpace(params["trade_no"])}
	if strings.TrimSpace(params["money"]) != "" {
		fen, err := ParseAmountToFen(params["money"])
		if err != nil {
			return nil, fmt.Errorf("上游查单金额无效: %w", err)
		}
		res.AmountFen = fen
	}
	status := 0
	if v, ok := body["status"]; ok {
		status = flexInt(json.RawMessage(fmt.Sprint(v)))
	}
	if status == 1 {
		res.Paid = true
	}
	return res, nil
}

func jsonValueString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	case nil:
		return "", false
	default:
		return fmt.Sprint(x), true
	}
}

func parseUpstreamNotify(cfg ChannelConfig, r *http.Request) (*NotifyResult, error) {
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("解析上游回调参数失败: %w", err)
	}
	params := make(map[string]string, len(r.Form))
	for k := range r.Form {
		params[k] = r.Form.Get(k)
	}
	if len(params) == 0 {
		return nil, errors.New("上游回调参数为空")
	}
	if st := strings.TrimSpace(params["sign_type"]); st != "" && !strings.EqualFold(st, "MD5") {
		return nil, errors.New("上游回调 sign_type 不是 MD5")
	}
	if !EpayVerify(params, cfg.Key) {
		return nil, errors.New("上游回调验签失败")
	}
	if pid := strings.TrimSpace(params["pid"]); pid != "" && strings.TrimSpace(cfg.PID) != "" && pid != strings.TrimSpace(cfg.PID) {
		return nil, errors.New("上游回调 PID 不匹配")
	}
	status := strings.TrimSpace(params["trade_status"])
	paid := status == "TRADE_SUCCESS" || status == "TRADE_FINISHED"
	amountFen := int64(0)
	if strings.TrimSpace(params["money"]) != "" {
		fen, err := ParseAmountToFen(params["money"])
		if err != nil {
			return nil, fmt.Errorf("上游回调金额无效: %w", err)
		}
		amountFen = fen
	}
	if paid && amountFen <= 0 {
		return nil, errors.New("上游回调缺少有效金额")
	}
	return &NotifyResult{
		OutTradeNo: strings.TrimSpace(params["out_trade_no"]),
		UpstreamNo: strings.TrimSpace(params["trade_no"]),
		AmountFen:  amountFen,
		Paid:       paid,
	}, nil
}
