package main

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type alipayMock struct {
	t          *testing.T
	appPub     *rsa.PublicKey
	aliPriv    *rsa.PrivateKey
	mu         sync.Mutex
	lastBiz    map[string]any
	precreates int
	queries    int
	closes     int
	server     *httptest.Server
}

func newAlipayMock(t *testing.T, appPub *rsa.PublicKey, aliPriv *rsa.PrivateKey) *alipayMock {
	t.Helper()
	m := &alipayMock{t: t, appPub: appPub, aliPriv: aliPriv}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *alipayMock) signedResponse(method string, node map[string]any) string {
	raw, _ := json.Marshal(node)
	sig, err := RSASignSHA256Base64(m.aliPriv, string(raw))
	if err != nil {
		m.t.Errorf("sign alipay mock response: %v", err)
	}
	key := strings.ReplaceAll(method, ".", "_") + "_response"
	return fmt.Sprintf(`{%q:%s,"sign":%q}`, key, raw, sig)
}

func (m *alipayMock) handle(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	params := map[string]string{}
	for k := range r.PostForm {
		params[k] = r.PostForm.Get(k)
	}
	if err := RSAVerifySHA256Base64(m.appPub, AlipayRequestSignContent(params), params["sign"]); err != nil {
		m.t.Errorf("alipay mock request signature invalid: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error_response":{"code":"40002","msg":"invalid sign"}}`))
		return
	}
	method := params["method"]
	var biz map[string]any
	_ = json.Unmarshal([]byte(params["biz_content"]), &biz)
	w.Header().Set("Content-Type", "application/json")
	switch method {
	case "alipay.trade.precreate":
		m.mu.Lock()
		m.lastBiz = biz
		m.precreates++
		m.mu.Unlock()
		if biz["subject"] == "PERMISSION_DENIED" {
			node := map[string]any{
				"code": "40004", "msg": "Business Failed",
				"sub_code": "ACQ.TRADE_NOT_ALLOWED", "sub_msg": "no permission",
			}
			raw, _ := json.Marshal(node)
			_, _ = fmt.Fprintf(w, `{"alipay_trade_precreate_response":%s}`, raw)
			return
		}
		node := map[string]any{
			"code": "10000", "msg": "Success",
			"out_trade_no": biz["out_trade_no"], "qr_code": "https://qr.alipay.com/test123",
		}
		_, _ = w.Write([]byte(m.signedResponse(method, node)))
	case "alipay.trade.query":
		m.mu.Lock()
		m.queries++
		m.mu.Unlock()
		node := map[string]any{
			"code": "10000", "msg": "Success", "out_trade_no": biz["out_trade_no"],
			"trade_no": "ALI-TRADE-1", "trade_status": "TRADE_SUCCESS", "total_amount": "12.34",
		}
		_, _ = w.Write([]byte(m.signedResponse(method, node)))
	case "alipay.trade.close":
		m.mu.Lock()
		m.closes++
		m.mu.Unlock()
		node := map[string]any{"code": "10000", "msg": "Success", "out_trade_no": biz["out_trade_no"]}
		_, _ = w.Write([]byte(m.signedResponse(method, node)))
	default:
		m.t.Errorf("unexpected alipay method: %s", method)
		_, _ = w.Write([]byte(`{"error_response":{"code":"40004","msg":"unsupported"}}`))
	}
}

func alipayTestConfig(t *testing.T, serverURL, appPriv, aliPub string) ChannelConfig {
	t.Helper()
	return ChannelConfig{
		AppID:             "2021000000000000",
		PrivateKey:        appPriv,
		PlatformPublicKey: aliPub,
		AlipayGateway:     serverURL,
		AlipayMode:        "auto",
	}
}

func TestAlipayPrecreateQueryClose(t *testing.T) {
	appPrivPEM, appPubPEM := generateTestRSA(t)
	aliPrivPEM, aliPubPEM := generateTestRSA(t)
	appPub := mustParsePublic(t, appPubPEM)
	aliPriv := mustParsePrivate(t, aliPrivPEM)
	mock := newAlipayMock(t, appPub, aliPriv)
	cfg := alipayTestConfig(t, mock.server.URL, appPrivPEM, aliPubPEM)
	if err := validateChannel(KindAlipay, cfg); err != nil {
		t.Fatalf("validateChannel: %v", err)
	}
	ch := Channel{ID: "ch_ali", Name: "支付宝测试", Kind: KindAlipay, Enabled: true, Config: cfg}
	order := &Order{
		TradeNo: "E20260101000000alipay1234", AmountFen: 1234, Type: "alipay",
		ChannelID: "ch_ali", ExpireAt: time.Now().Add(30 * time.Minute).Unix(),
	}
	subject := "AI 服务费 ¥12.34"
	res, err := dispatchToChannel(context.Background(), ch, order, subject, "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("dispatchToChannel: %v", err)
	}
	if res.Mode != ModeQRCode || res.CodeURL != "https://qr.alipay.com/test123" {
		t.Fatalf("unexpected dispatch result: %+v", res)
	}
	mock.mu.Lock()
	biz := mock.lastBiz
	mock.mu.Unlock()
	if biz["subject"] != subject || biz["total_amount"] != "12.34" || biz["out_trade_no"] != order.TradeNo {
		t.Fatalf("unexpected biz_content: %#v", biz)
	}
	if _, ok := biz["time_expire"].(string); !ok {
		t.Fatalf("time_expire should be set: %#v", biz)
	}

	qr, err := queryFromChannel(context.Background(), ch, order)
	if err != nil {
		t.Fatalf("queryFromChannel: %v", err)
	}
	if !qr.Paid || qr.Closed || qr.UpstreamNo != "ALI-TRADE-1" || qr.AmountFen != 1234 {
		t.Fatalf("unexpected query result: %+v", qr)
	}
	if err := closeAtChannel(context.Background(), ch, order); err != nil {
		t.Fatalf("closeAtChannel: %v", err)
	}
	mock.mu.Lock()
	if mock.queries != 1 || mock.closes != 1 {
		t.Fatalf("expected 1 query and 1 close, got %d/%d", mock.queries, mock.closes)
	}
	mock.mu.Unlock()
}

func TestAlipayAutoFallbackToPagePay(t *testing.T) {
	appPrivPEM, appPubPEM := generateTestRSA(t)
	aliPrivPEM, aliPubPEM := generateTestRSA(t)
	appPub := mustParsePublic(t, appPubPEM)
	aliPriv := mustParsePrivate(t, aliPrivPEM)
	mock := newAlipayMock(t, appPub, aliPriv)
	cfg := alipayTestConfig(t, mock.server.URL, appPrivPEM, aliPubPEM)
	ch := Channel{ID: "ch_ali", Name: "支付宝测试", Kind: KindAlipay, Enabled: true, Config: cfg}
	order := &Order{
		TradeNo: "E20260101000000alipay5678", AmountFen: 500, Type: "alipay",
		ChannelID: "ch_ali", ExpireAt: time.Now().Add(20 * time.Minute).Unix(),
	}
	res, err := dispatchToChannel(context.Background(), ch, order, "PERMISSION_DENIED", "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("dispatch auto fallback: %v", err)
	}
	if res.Mode != ModePage || res.PayURL == "" {
		t.Fatalf("expected page pay fallback, got %+v", res)
	}
	u, err := url.Parse(res.PayURL)
	if err != nil {
		t.Fatalf("parse page pay url: %v", err)
	}
	params := map[string]string{}
	for k := range u.Query() {
		params[k] = u.Query().Get(k)
	}
	if params["method"] != "alipay.trade.page.pay" || params["sign_type"] != "RSA2" {
		t.Fatalf("unexpected page pay params: %#v", params)
	}
	if params["notify_url"] != "https://pay.example.com/epay/notify/alipay/ch_ali" {
		t.Fatalf("notify_url = %q", params["notify_url"])
	}
	if params["return_url"] != "https://pay.example.com/epay/return/alipay/ch_ali" {
		t.Fatalf("return_url = %q", params["return_url"])
	}
	if err := RSAVerifySHA256Base64(appPub, AlipayRequestSignContent(params), params["sign"]); err != nil {
		t.Fatalf("page pay signature invalid: %v", err)
	}
	var biz map[string]any
	if err := json.Unmarshal([]byte(params["biz_content"]), &biz); err != nil {
		t.Fatalf("decode biz_content: %v", err)
	}
	if biz["product_code"] != "FAST_INSTANT_TRADE_PAY" || biz["total_amount"] != "5.00" || biz["subject"] != "PERMISSION_DENIED" {
		t.Fatalf("unexpected page biz: %#v", biz)
	}

	// 强制 precreate 时不再回落到 page。
	cfg.AlipayMode = "precreate"
	ch.Config = cfg
	if _, err := dispatchToChannel(context.Background(), ch, order, "PERMISSION_DENIED", "https://pay.example.com/epay"); err == nil {
		t.Fatal("forced precreate should return permission error")
	}

	// 强制 page 模式直接生成 page URL，不再尝试 precreate。
	mock.mu.Lock()
	beforePrecreates := mock.precreates
	mock.mu.Unlock()
	cfg.AlipayMode = "page"
	ch.Config = cfg
	res, err = dispatchToChannel(context.Background(), ch, order, "直接网页支付", "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("forced page dispatch: %v", err)
	}
	if res.Mode != ModePage {
		t.Fatalf("expected page mode, got %+v", res)
	}
	mock.mu.Lock()
	afterPrecreates := mock.precreates
	mock.mu.Unlock()
	if afterPrecreates != beforePrecreates {
		t.Fatal("page mode should not call precreate")
	}
}

func TestAlipayNotifyVerify(t *testing.T) {
	appPrivPEM, appPubPEM := generateTestRSA(t)
	aliPrivPEM, aliPubPEM := generateTestRSA(t)
	_ = appPubPEM
	aliPriv := mustParsePrivate(t, aliPrivPEM)
	cfg := alipayTestConfig(t, "https://openapi.alipay.com/gateway.do", appPrivPEM, aliPubPEM)

	buildNotify := func(beforeSign, afterSign map[string]string) *http.Request {
		params := map[string]string{
			"app_id": "2021000000000000", "out_trade_no": "E20260101000000alipay1234",
			"trade_no": "2026010122001400000000000001", "trade_status": "TRADE_SUCCESS",
			"total_amount": "12.34", "sign_type": "RSA2",
		}
		for k, v := range beforeSign {
			params[k] = v
		}
		sig, err := RSASignSHA256Base64(aliPriv, AlipayNotifySignContent(params))
		if err != nil {
			t.Fatalf("sign notify: %v", err)
		}
		for k, v := range afterSign {
			params[k] = v
		}
		params["sign"] = sig
		form := url.Values{}
		for k, v := range params {
			form.Set(k, v)
		}
		req := httptest.NewRequest(http.MethodPost, "/notify/alipay/ch_ali", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}

	res, err := parseAlipayNotify(cfg, buildNotify(nil, nil))
	if err != nil {
		t.Fatalf("parseAlipayNotify: %v", err)
	}
	if !res.Paid || res.OutTradeNo != "E20260101000000alipay1234" || res.UpstreamNo != "2026010122001400000000000001" || res.AmountFen != 1234 {
		t.Fatalf("unexpected notify result: %+v", res)
	}
	// 篡改金额但沿用旧签名。
	if _, err := parseAlipayNotify(cfg, buildNotify(nil, map[string]string{"total_amount": "99.99"})); err == nil {
		t.Fatal("tampered amount must fail signature verification")
	}
	// 合法的签名但 app_id 不匹配。
	if _, err := parseAlipayNotify(cfg, buildNotify(map[string]string{"app_id": "2021999999999999"}, nil)); err == nil {
		t.Fatal("mismatched app_id must fail")
	}
	// 非 RSA2 降级。
	if _, err := parseAlipayNotify(cfg, buildNotify(map[string]string{"sign_type": "RSA"}, nil)); err == nil {
		t.Fatal("non-RSA2 sign_type must fail")
	}
	// 非成功状态：返回 Paid=false 且不应报错，由上层回复 success 忽略。
	req := buildNotify(map[string]string{"trade_status": "WAIT_BUYER_PAY"}, nil)
	res, err = parseAlipayNotify(cfg, req)
	if err != nil || res.Paid {
		t.Fatalf("non-success notify should parse as unpaid, got %+v err=%v", res, err)
	}
}

func TestAlipayConfigValidation(t *testing.T) {
	appPriv, _ := generateTestRSA(t)
	_, aliPub := generateTestRSA(t)
	base := alipayTestConfig(t, "", appPriv, aliPub)
	if err := validateChannel(KindAlipay, base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := base
	bad.AppID = ""
	if err := validateChannel(KindAlipay, bad); err == nil {
		t.Fatal("missing app_id should fail")
	}
	bad = base
	bad.AlipayMode = "unknown"
	if err := validateChannel(KindAlipay, bad); err == nil {
		t.Fatal("unknown mode should fail")
	}
	bad = base
	bad.AlipayGateway = "ftp://openapi.alipay.com/gateway.do"
	if err := validateChannel(KindAlipay, bad); err == nil {
		t.Fatal("ftp gateway should fail")
	}
	bad = base
	bad.PlatformPublicKey = "invalid"
	if err := validateChannel(KindAlipay, bad); err == nil {
		t.Fatal("invalid public key should fail")
	}
}

func TestAlipayMobileWap(t *testing.T) {
	appPrivPEM, appPubPEM := generateTestRSA(t)
	aliPrivPEM, aliPubPEM := generateTestRSA(t)
	appPub := mustParsePublic(t, appPubPEM)
	aliPriv := mustParsePrivate(t, aliPrivPEM)
	mock := newAlipayMock(t, appPub, aliPriv)
	cfg := alipayTestConfig(t, mock.server.URL, appPrivPEM, aliPubPEM)
	ch := Channel{ID: "ch_ali", Name: "支付宝测试", Kind: KindAlipay, Enabled: true, Config: cfg}
	order := &Order{
		TradeNo: "E20260101000000aliwap", AmountFen: 1234, Type: "alipay",
		ChannelID: "ch_ali", PayScene: SceneMobile,
		ExpireAt: time.Now().Add(30 * time.Minute).Unix(),
	}

	res, err := dispatchToChannel(context.Background(), ch, order, "支付宝手机商品", "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("alipay mobile wap dispatch: %v", err)
	}
	if res.Mode != ModeWap || res.PayURL == "" || res.CodeURL != "" {
		t.Fatalf("expected wap result, got %+v", res)
	}
	u, err := url.Parse(res.PayURL)
	if err != nil {
		t.Fatalf("parse wap url: %v", err)
	}
	q := u.Query()
	if q.Get("method") != "alipay.trade.wap.pay" || q.Get("app_id") != "2021000000000000" || q.Get("sign_type") != "RSA2" {
		t.Fatalf("unexpected wap method/app: %v", q)
	}
	if q.Get("notify_url") != "https://pay.example.com/epay/notify/alipay/ch_ali" ||
		q.Get("return_url") != "https://pay.example.com/epay/return/alipay/ch_ali" {
		t.Fatalf("unexpected wap notify/return: %v", q)
	}
	var biz map[string]any
	if err := json.Unmarshal([]byte(q.Get("biz_content")), &biz); err != nil {
		t.Fatalf("wap biz_content: %v", err)
	}
	if biz["product_code"] != "QUICK_WAP_WAY" || biz["total_amount"] != "12.34" || biz["subject"] != "支付宝手机商品" ||
		biz["out_trade_no"] != order.TradeNo {
		t.Fatalf("unexpected wap biz: %v", biz)
	}
	if !strings.Contains(fmt.Sprint(biz["quit_url"]), "/pay/"+order.TradeNo) {
		t.Fatalf("unexpected quit_url: %v", biz["quit_url"])
	}
	params := map[string]string{}
	for k := range q {
		if k == "sign" {
			continue
		}
		params[k] = q.Get(k)
	}
	if err := RSAVerifySHA256Base64(appPub, AlipayRequestSignContent(params), q.Get("sign")); err != nil {
		t.Fatalf("wap request signature invalid: %v", err)
	}
	mock.mu.Lock()
	precreates := mock.precreates
	mock.mu.Unlock()
	if precreates != 0 {
		t.Fatalf("wap should not call precreate, got %d calls", precreates)
	}

	// 强制 wap：即使在电脑场景也使用手机网站支付。
	cfgWap := cfg
	cfgWap.AlipayMode = "wap"
	chWap := Channel{ID: "ch_ali_wap", Name: "支付宝强制WAP", Kind: KindAlipay, Enabled: true, Config: cfgWap}
	orderPC := *order
	orderPC.TradeNo = "E20260101000000aliwappc"
	orderPC.ChannelID = "ch_ali_wap"
	orderPC.PayScene = ScenePC
	resPC, err := dispatchToChannel(context.Background(), chWap, &orderPC, "强制WAP商品", "https://pay.example.com/epay")
	if err != nil || resPC.Mode != ModeWap {
		t.Fatalf("forced wap on pc: res=%+v err=%v", resPC, err)
	}

	// 强制 precreate：手机场景仍保持扫码，不自动拉起。
	cfgPre := cfg
	cfgPre.AlipayMode = "precreate"
	chPre := Channel{ID: "ch_ali_pre", Name: "支付宝强制扫码", Kind: KindAlipay, Enabled: true, Config: cfgPre}
	orderMobile := *order
	orderMobile.TradeNo = "E20260101000000alipre"
	orderMobile.ChannelID = "ch_ali_pre"
	resPre, err := dispatchToChannel(context.Background(), chPre, &orderMobile, "强制扫码商品", "https://pay.example.com/epay")
	if err != nil || resPre.Mode != ModeQRCode {
		t.Fatalf("forced precreate on mobile: res=%+v err=%v", resPre, err)
	}

	// 微信内浏览器同样走 WAP，由收银台提示到浏览器打开。
	orderWX := *order
	orderWX.TradeNo = "E20260101000000aliwx"
	orderWX.PayScene = SceneWeChat
	resWX, err := dispatchToChannel(context.Background(), ch, &orderWX, "微信内支付宝", "https://pay.example.com/epay")
	if err != nil || resWX.Mode != ModeWap {
		t.Fatalf("wechat scene alipay wap: res=%+v err=%v", resWX, err)
	}
}
