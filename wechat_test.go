package main

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type wechatMock struct {
	t           *testing.T
	merchant    *rsa.PublicKey
	mu          sync.Mutex
	native      wechatNativeReq
	h5          wechatH5Req
	jsapi       wechatJSAPIReq
	failNext    bool
	failH5      bool
	failJSAPI   bool
	mpSecret    string
	oauthOpenID string
	oauthCalls  int
	server      *httptest.Server
}

func newWechatMock(t *testing.T, merchantPub *rsa.PublicKey) *wechatMock {
	t.Helper()
	m := &wechatMock{t: t, merchant: merchantPub}
	mux := http.NewServeMux()
	mux.HandleFunc("/v3/pay/transactions/native", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !m.verifyAuth(r, body) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"SIGN_ERROR","message":"bad auth"}`))
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.failNext {
			m.failNext = false
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"PARAM_ERROR","message":"模拟微信下单失败"}`))
			return
		}
		var req wechatNativeReq
		if err := json.Unmarshal(body, &req); err != nil {
			m.t.Errorf("decode native request: %v", err)
		}
		m.native = req
		_, _ = w.Write([]byte(`{"code_url":"weixin://wxpay/bizpayurl?pr=TESTQR"}`))
	})
	mux.HandleFunc("/v3/pay/transactions/h5", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !m.verifyAuth(r, body) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"SIGN_ERROR","message":"bad auth"}`))
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.failH5 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"NO_AUTH","message":"未开通H5支付"}`))
			return
		}
		var req wechatH5Req
		if err := json.Unmarshal(body, &req); err != nil {
			m.t.Errorf("decode h5 request: %v", err)
		}
		m.h5 = req
		_, _ = w.Write([]byte(`{"h5_url":"https://wx.tenpay.com/cgi-bin/mmpayweb-bin/checkmweb?prepay_id=H5PREPAY"}`))
	})
	mux.HandleFunc("/v3/pay/transactions/jsapi", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !m.verifyAuth(r, body) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"SIGN_ERROR","message":"bad auth"}`))
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.failJSAPI {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"PARAM_ERROR","message":"模拟JSAPI失败"}`))
			return
		}
		var req wechatJSAPIReq
		if err := json.Unmarshal(body, &req); err != nil {
			m.t.Errorf("decode jsapi request: %v", err)
		}
		m.jsapi = req
		if req.Payer.OpenID == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"PARAM_ERROR","message":"缺少openid"}`))
			return
		}
		_, _ = w.Write([]byte(`{"prepay_id":"wx20260101prepay"}`))
	})
	mux.HandleFunc("/sns/oauth2/access_token", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		m.mu.Lock()
		defer m.mu.Unlock()
		m.oauthCalls++
		if q.Get("appid") != "wx_app_123" || q.Get("secret") != m.mpSecret || q.Get("code") == "" || q.Get("grant_type") != "authorization_code" {
			_, _ = w.Write([]byte(`{"errcode":40029,"errmsg":"invalid code"}`))
			return
		}
		openID := m.oauthOpenID
		if openID == "" {
			openID = "o_test_openid"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"openid": openID, "access_token": "token"})
	})
	mux.HandleFunc("/v3/pay/transactions/out-trade-no/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !m.verifyAuth(r, body) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"SIGN_ERROR","message":"bad auth"}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/close") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write([]byte(`{"trade_state":"SUCCESS","transaction_id":"WX-TX-1","amount":{"total":1234,"currency":"CNY"}}`))
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *wechatMock) verifyAuth(r *http.Request, body []byte) bool {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "WECHATPAY2-SHA256-RSA2048 ") {
		m.t.Errorf("unexpected authorization header: %q", auth)
		return false
	}
	fields := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(auth, "WECHATPAY2-SHA256-RSA2048 "), ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		fields[kv[0]] = strings.Trim(kv[1], `"`)
	}
	for _, k := range []string{"mchid", "nonce_str", "signature", "timestamp", "serial_no"} {
		if fields[k] == "" {
			m.t.Errorf("authorization missing %s: %q", k, auth)
			return false
		}
	}
	msg := r.Method + "\n" + r.URL.RequestURI() + "\n" + fields["timestamp"] + "\n" + fields["nonce_str"] + "\n" + string(body) + "\n"
	if err := RSAVerifySHA256Base64(m.merchant, msg, fields["signature"]); err != nil {
		m.t.Errorf("verify request signature: %v", err)
		return false
	}
	if fields["mchid"] != "1900000001" || fields["serial_no"] != "SERIAL123" {
		m.t.Errorf("unexpected mchid/serial: %v", fields)
		return false
	}
	return true
}

func wechatTestChannelConfig(t *testing.T, serverURL, merchantPriv, platformPub string) ChannelConfig {
	t.Helper()
	return ChannelConfig{
		AppID:             "wx_app_123",
		MchID:             "1900000001",
		SerialNo:          "SERIAL123",
		PrivateKey:        merchantPriv,
		APIv3Key:          "12345678901234567890123456789012",
		PlatformPublicKey: platformPub,
		WechatAPIBase:     serverURL,
	}
}

func TestWechatNativeQueryClose(t *testing.T) {
	merchantPriv, merchantPubPEM := generateTestRSA(t)
	_, platformPubPEM := generateTestRSA(t)
	merchantPub := mustParsePublic(t, merchantPubPEM)
	mock := newWechatMock(t, merchantPub)
	cfg := wechatTestChannelConfig(t, mock.server.URL, merchantPriv, platformPubPEM)
	if err := validateChannel(KindWechat, cfg); err != nil {
		t.Fatalf("validateChannel: %v", err)
	}
	ch := Channel{ID: "ch_wx", Name: "微信测试", Kind: KindWechat, Enabled: true, Config: cfg}
	order := &Order{
		TradeNo: "E20260101000000abcdef1234", AmountFen: 1234, Type: "wxpay",
		ChannelID: "ch_wx", ExpireAt: time.Now().Add(30 * time.Minute).Unix(),
	}
	subject := "AI 服务费 ¥12.34"
	res, err := dispatchToChannel(context.Background(), ch, order, subject, "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("dispatchToChannel: %v", err)
	}
	if res.Mode != ModeQRCode || res.CodeURL != "weixin://wxpay/bizpayurl?pr=TESTQR" {
		t.Fatalf("unexpected dispatch result: %+v", res)
	}
	mock.mu.Lock()
	native := mock.native
	mock.mu.Unlock()
	if native.AppID != "wx_app_123" || native.MchID != "1900000001" || native.Description != subject {
		t.Fatalf("unexpected native request: %+v", native)
	}
	if native.OutTradeNo != order.TradeNo || native.Amount.Total != 1234 || native.Amount.Currency != "CNY" {
		t.Fatalf("unexpected native amount/order: %+v", native)
	}
	wantNotify := "https://pay.example.com/epay/notify/wechat/ch_wx"
	if native.NotifyURL != wantNotify {
		t.Fatalf("notify_url = %q, want %q", native.NotifyURL, wantNotify)
	}
	if native.TimeExpire == "" {
		t.Fatal("time_expire should be sent for orders with enough remaining time")
	}

	qr, err := queryFromChannel(context.Background(), ch, order)
	if err != nil {
		t.Fatalf("queryFromChannel: %v", err)
	}
	if !qr.Paid || qr.Closed || qr.UpstreamNo != "WX-TX-1" || qr.AmountFen != 1234 {
		t.Fatalf("unexpected query result: %+v", qr)
	}
	if err := closeAtChannel(context.Background(), ch, order); err != nil {
		t.Fatalf("closeAtChannel: %v", err)
	}

	mock.mu.Lock()
	mock.failNext = true
	mock.mu.Unlock()
	if _, err := dispatchToChannel(context.Background(), ch, order, subject, "https://pay.example.com/epay"); err == nil || !strings.Contains(err.Error(), "模拟微信下单失败") {
		t.Fatalf("expected provider error, got %v", err)
	}
}

func TestWechatNotifyVerifyAndDecrypt(t *testing.T) {
	merchantPriv, merchantPubPEM := generateTestRSA(t)
	platformPrivPEM, platformPubPEM := generateTestRSA(t)
	platformPriv := mustParsePrivate(t, platformPrivPEM)
	_ = merchantPubPEM
	cfg := wechatTestChannelConfig(t, "https://api.mch.weixin.qq.com", merchantPriv, platformPubPEM)
	cfg.PlatformSerial = "PUB_KEY_ID_123"

	plain := []byte(`{"mchid":"1900000001","appid":"wx_app_123","out_trade_no":"E20260101000000abcdef1234","transaction_id":"WX-TX-9","trade_state":"SUCCESS","amount":{"total":1234,"currency":"CNY"},"payer":{"openid":"o_test"}}`)
	apiV3Key := []byte(cfg.APIv3Key)
	resourceNonce := "0123456789ab"
	aad := "transaction"
	ciphertext, err := encryptWechatAESGCM(apiV3Key, resourceNonce, aad, plain)
	if err != nil {
		t.Fatalf("encrypt notify: %v", err)
	}
	envelope := map[string]any{
		"id": "evt_1", "event_type": "TRANSACTION.SUCCESS",
		"resource": map[string]any{
			"algorithm": "AEAD_AES_256_GCM", "ciphertext": ciphertext,
			"associated_data": aad, "nonce": resourceNonce,
		},
	}
	body, _ := json.Marshal(envelope)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	headerNonce := "notify-nonce-123"
	sig, err := RSASignSHA256Base64(platformPriv, ts+"\n"+headerNonce+"\n"+string(body)+"\n")
	if err != nil {
		t.Fatalf("sign notify: %v", err)
	}
	headers := http.Header{}
	headers.Set("Wechatpay-Timestamp", ts)
	headers.Set("Wechatpay-Nonce", headerNonce)
	headers.Set("Wechatpay-Signature", sig)
	headers.Set("Wechatpay-Serial", "PUB_KEY_ID_123")

	res, err := parseWechatNotify(cfg, headers, body)
	if err != nil {
		t.Fatalf("parseWechatNotify: %v", err)
	}
	if !res.Paid || res.UpstreamNo != "WX-TX-9" || res.AmountFen != 1234 || res.OutTradeNo != "E20260101000000abcdef1234" {
		t.Fatalf("unexpected notify result: %+v", res)
	}

	// 篡改密文但不重签：验签失败。
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)-30] ^= 0x01
	if _, err := parseWechatNotify(cfg, headers, tampered); err == nil {
		t.Fatal("tampered body must fail verification")
	}

	// 正确签名但密文错误：解密失败。
	badEnvelope, _ := json.Marshal(map[string]any{
		"event_type": "TRANSACTION.SUCCESS",
		"resource": map[string]any{
			"algorithm": "AEAD_AES_256_GCM", "ciphertext": base64.StdEncoding.EncodeToString([]byte("not-a-valid-cipher")),
			"associated_data": aad, "nonce": resourceNonce,
		},
	})
	badSig, _ := RSASignSHA256Base64(platformPriv, ts+"\n"+headerNonce+"\n"+string(badEnvelope)+"\n")
	badHeaders := headers.Clone()
	badHeaders.Set("Wechatpay-Signature", badSig)
	if _, err := parseWechatNotify(cfg, badHeaders, badEnvelope); err == nil {
		t.Fatal("invalid ciphertext must fail decryption")
	}

	// 过旧时间戳：拒绝。
	oldTs := strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10)
	oldSig, _ := RSASignSHA256Base64(platformPriv, oldTs+"\n"+headerNonce+"\n"+string(body)+"\n")
	oldHeaders := headers.Clone()
	oldHeaders.Set("Wechatpay-Timestamp", oldTs)
	oldHeaders.Set("Wechatpay-Signature", oldSig)
	if _, err := parseWechatNotify(cfg, oldHeaders, body); err == nil {
		t.Fatal("stale timestamp must be rejected")
	}

	// 平台公钥 ID 不匹配：拒绝。
	badSerial := headers.Clone()
	badSerial.Set("Wechatpay-Serial", "PUB_KEY_ID_OTHER")
	if _, err := parseWechatNotify(cfg, badSerial, body); err == nil {
		t.Fatal("mismatched platform serial must be rejected")
	}
}

func TestWechatConfigValidation(t *testing.T) {
	priv, pubPEM := generateTestRSA(t)
	base := wechatTestChannelConfig(t, "", priv, pubPEM)
	if err := validateChannel(KindWechat, base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := base
	bad.APIv3Key = "short"
	if err := validateChannel(KindWechat, bad); err == nil {
		t.Fatal("short APIv3 key should fail")
	}
	bad = base
	bad.PrivateKey = "not a key"
	if err := validateChannel(KindWechat, bad); err == nil {
		t.Fatal("invalid private key should fail")
	}
	bad = base
	bad.PlatformPublicKey = ""
	if err := validateChannel(KindWechat, bad); err == nil {
		t.Fatal("missing platform public key should fail")
	}
	bad = base
	bad.WechatAPIBase = "ftp://example.com"
	if err := validateChannel(KindWechat, bad); err == nil {
		t.Fatal("invalid API base should fail")
	}
}

func TestWechatMobileH5AndFallback(t *testing.T) {
	merchantPriv, merchantPubPEM := generateTestRSA(t)
	_, platformPubPEM := generateTestRSA(t)
	mock := newWechatMock(t, mustParsePublic(t, merchantPubPEM))
	cfg := wechatTestChannelConfig(t, mock.server.URL, merchantPriv, platformPubPEM)
	ch := Channel{ID: "ch_wx", Name: "微信测试", Kind: KindWechat, Enabled: true, Config: cfg}
	order := &Order{
		TradeNo: "E20260101000000mobileh5", AmountFen: 1234, Type: "wxpay",
		ChannelID: "ch_wx", ClientIP: "203.0.113.88", PayScene: SceneMobile,
		ExpireAt: time.Now().Add(30 * time.Minute).Unix(),
	}
	subject := "手机端商品 ¥12.34"
	res, err := dispatchToChannel(context.Background(), ch, order, subject, "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("mobile H5 dispatch: %v", err)
	}
	if res.Mode != ModeH5 || res.PayURL == "" || res.CodeURL != "" {
		t.Fatalf("unexpected h5 result: %+v", res)
	}
	h5u, err := url.Parse(res.PayURL)
	if err != nil || h5u.Host != "wx.tenpay.com" || h5u.Path != "/cgi-bin/mmpayweb-bin/checkmweb" ||
		h5u.Query().Get("prepay_id") != "H5PREPAY" ||
		h5u.Query().Get("redirect_url") != "https://pay.example.com/epay/pay/"+order.TradeNo {
		t.Fatalf("unexpected h5_url: %q err=%v", res.PayURL, err)
	}
	mock.mu.Lock()
	h5req := mock.h5
	mock.mu.Unlock()
	if h5req.AppID != "wx_app_123" || h5req.MchID != "1900000001" || h5req.Description != subject ||
		h5req.OutTradeNo != order.TradeNo || h5req.Amount.Total != 1234 || h5req.Amount.Currency != "CNY" {
		t.Fatalf("unexpected h5 request: %+v", h5req)
	}
	if h5req.NotifyURL != "https://pay.example.com/epay/notify/wechat/ch_wx" {
		t.Fatalf("h5 notify_url = %q", h5req.NotifyURL)
	}
	if h5req.SceneInfo.PayerClientIP != "203.0.113.88" || h5req.SceneInfo.H5Info.Type != "Wap" {
		t.Fatalf("unexpected h5 scene_info: %+v", h5req.SceneInfo)
	}
	if h5req.TimeExpire == "" {
		t.Fatal("h5 time_expire should be set")
	}

	// H5 未开通等错误自动回落 Native 扫码，并记录说明。
	mock.mu.Lock()
	mock.failH5 = true
	mock.mu.Unlock()
	order2 := *order
	order2.TradeNo = "E20260101000000mobileh5fb"
	res2, err := dispatchToChannel(context.Background(), ch, &order2, subject, "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("h5 fallback dispatch: %v", err)
	}
	if res2.Mode != ModeQRCode || res2.CodeURL != "weixin://wxpay/bizpayurl?pr=TESTQR" {
		t.Fatalf("expected native fallback, got %+v", res2)
	}
	if !strings.Contains(res2.Note, "H5") || !strings.Contains(res2.Note, "未开通H5支付") {
		t.Fatalf("fallback note missing h5 error: %q", res2.Note)
	}
	mock.mu.Lock()
	nativeReq := mock.native
	mock.mu.Unlock()
	if nativeReq.OutTradeNo != order2.TradeNo || nativeReq.Amount.Total != 1234 {
		t.Fatalf("native fallback request mismatch: %+v", nativeReq)
	}
}

func TestWechatJSAPIAndOAuth(t *testing.T) {
	merchantPriv, merchantPubPEM := generateTestRSA(t)
	_, platformPubPEM := generateTestRSA(t)
	merchantPub := mustParsePublic(t, merchantPubPEM)
	mock := newWechatMock(t, merchantPub)
	mock.mpSecret = "mp-test-secret"
	mock.oauthOpenID = "o_openid_123"
	cfg := wechatTestChannelConfig(t, mock.server.URL, merchantPriv, platformPubPEM)
	cfg.MPSecret = mock.mpSecret
	cfg.MPAPIBase = mock.server.URL
	cfg.MPOAuthURL = mock.server.URL + "/connect/oauth2/authorize"
	if err := validateChannel(KindWechat, cfg); err != nil {
		t.Fatalf("validate config with MP fields: %v", err)
	}

	authURL, err := buildWechatOAuthURL(cfg, "https://pay.example.com/epay", "E20260101000000oauth", "ch_wx")
	if err != nil {
		t.Fatalf("buildWechatOAuthURL: %v", err)
	}
	if !strings.HasSuffix(authURL, "#wechat_redirect") || !strings.HasPrefix(authURL, mock.server.URL+"/connect/oauth2/authorize?") {
		t.Fatalf("unexpected OAuth URL: %s", authURL)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse OAuth URL: %v", err)
	}
	q := u.Query()
	if q.Get("appid") != "wx_app_123" || q.Get("response_type") != "code" || q.Get("scope") != "snsapi_base" ||
		q.Get("state") != "E20260101000000oauth.ch_wx" ||
		q.Get("redirect_uri") != "https://pay.example.com/epay/pay/E20260101000000oauth/wx-oauth" {
		t.Fatalf("unexpected OAuth query: %v", q)
	}

	openID, err := exchangeWechatOAuthCode(context.Background(), cfg, "CODE-1")
	if err != nil {
		t.Fatalf("exchangeWechatOAuthCode: %v", err)
	}
	if openID != "o_openid_123" {
		t.Fatalf("openid = %q", openID)
	}
	mock.mu.Lock()
	oauthCalls := mock.oauthCalls
	mock.mu.Unlock()
	if oauthCalls != 1 {
		t.Fatalf("oauth calls = %d, want 1", oauthCalls)
	}
	badCfg := cfg
	badCfg.MPSecret = "wrong-secret-must-not-leak"
	if _, err := exchangeWechatOAuthCode(context.Background(), badCfg, "CODE-1"); err == nil {
		t.Fatal("wrong AppSecret should fail token exchange")
	} else if strings.Contains(err.Error(), badCfg.MPSecret) {
		t.Fatalf("OAuth error leaked AppSecret: %v", err)
	}

	ch := Channel{ID: "ch_wx", Name: "微信测试", Kind: KindWechat, Enabled: true, Config: cfg}
	order := &Order{
		TradeNo: "E20260101000000jsapi", AmountFen: 500, Type: "wxpay",
		ChannelID: "ch_wx", ClientIP: "203.0.113.9", PayScene: SceneWeChat, OpenID: "o_openid_123",
		ExpireAt: time.Now().Add(30 * time.Minute).Unix(),
	}
	res, err := dispatchToChannel(context.Background(), ch, order, "微信内商品", "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("jsapi dispatch: %v", err)
	}
	if res.Mode != ModeJSAPI || res.PrepayID != "wx20260101prepay" || res.PayURL != "" || res.CodeURL != "" {
		t.Fatalf("unexpected jsapi result: %+v", res)
	}
	mock.mu.Lock()
	jsReq := mock.jsapi
	mock.mu.Unlock()
	if jsReq.AppID != "wx_app_123" || jsReq.MchID != "1900000001" || jsReq.OutTradeNo != order.TradeNo ||
		jsReq.Payer.OpenID != "o_openid_123" || jsReq.Amount.Total != 500 || jsReq.Description != "微信内商品" {
		t.Fatalf("unexpected jsapi request: %+v", jsReq)
	}
	if jsReq.NotifyURL != "https://pay.example.com/epay/notify/wechat/ch_wx" {
		t.Fatalf("jsapi notify_url = %q", jsReq.NotifyURL)
	}

	params, err := buildWechatJSAPIParams(cfg, res.PrepayID)
	if err != nil {
		t.Fatalf("buildWechatJSAPIParams: %v", err)
	}
	if params["appId"] != "wx_app_123" || params["package"] != "prepay_id=wx20260101prepay" || params["signType"] != "RSA" {
		t.Fatalf("unexpected jsapi params: %v", params)
	}
	msg := params["appId"] + "\n" + params["timeStamp"] + "\n" + params["nonceStr"] + "\n" + params["package"] + "\n"
	if err := RSAVerifySHA256Base64(merchantPub, msg, params["paySign"]); err != nil {
		t.Fatalf("jsapi paySign invalid: %v", err)
	}

	// 微信内未取得 openid：回落 Native，并记录说明。
	noOpenID := *order
	noOpenID.TradeNo = "E20260101000000jsapiopenid"
	noOpenID.OpenID = ""
	res2, err := dispatchToChannel(context.Background(), ch, &noOpenID, "微信内商品", "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("wechat fallback without openid: %v", err)
	}
	if res2.Mode != ModeQRCode || !strings.Contains(res2.Note, "openid") {
		t.Fatalf("expected native fallback with openid note, got %+v", res2)
	}

	// JSAPI 下单失败：回落 Native。
	mock.mu.Lock()
	mock.failJSAPI = true
	mock.mu.Unlock()
	failJS := *order
	failJS.TradeNo = "E20260101000000jsapifail"
	res3, err := dispatchToChannel(context.Background(), ch, &failJS, "微信内商品", "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("jsapi failure fallback: %v", err)
	}
	if res3.Mode != ModeQRCode || !strings.Contains(res3.Note, "JSAPI") {
		t.Fatalf("expected native fallback with JSAPI note, got %+v", res3)
	}

	// 未配置公众号 AppSecret：直接使用 Native 扫码回落。
	noMP := cfg
	noMP.MPSecret = ""
	chNoMP := Channel{ID: "ch_wx_nomp", Name: "微信无公众号", Kind: KindWechat, Enabled: true, Config: noMP}
	orderNoMP := *order
	orderNoMP.ChannelID = "ch_wx_nomp"
	orderNoMP.TradeNo = "E20260101000000nomp"
	res4, err := dispatchToChannel(context.Background(), chNoMP, &orderNoMP, "微信内商品", "https://pay.example.com/epay")
	if err != nil {
		t.Fatalf("wechat without MPSecret: %v", err)
	}
	if res4.Mode != ModeQRCode || res4.Note == "" {
		t.Fatalf("expected native fallback without MPSecret, got %+v", res4)
	}
}
