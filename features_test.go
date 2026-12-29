package main

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func rsaSignedEpayParams(t *testing.T, params map[string]string, privatePEM string, ts int64) url.Values {
	t.Helper()
	clone := make(map[string]string, len(params)+3)
	for k, v := range params {
		clone[k] = v
	}
	clone["timestamp"] = strconv.FormatInt(ts, 10)
	clone["sign_type"] = "RSA"
	if err := EpayRSASignParams(clone, mustParsePrivate(t, privatePEM), false); err != nil {
		t.Fatalf("sign RSA params: %v", err)
	}
	q := url.Values{}
	for k, v := range clone {
		q.Set(k, v)
	}
	return q
}

func TestFrameAncestorsAndDomainNormalization(t *testing.T) {
	frame, err := NormalizeFrameAncestors("https://console.leefun.top, *.leefun.top\n'self'")
	if err != nil {
		t.Fatalf("NormalizeFrameAncestors: %v", err)
	}
	if frame != "'self' https://console.leefun.top https://*.leefun.top" {
		t.Fatalf("frame ancestors = %q", frame)
	}
	if got := frameAncestorsCSP(frame); got != "frame-ancestors 'self' https://console.leefun.top https://*.leefun.top" {
		t.Fatalf("CSP = %q", got)
	}
	if got := frameAncestorsCSP(""); got != "frame-ancestors 'none'" {
		t.Fatalf("empty CSP = %q", got)
	}
	for _, bad := range []string{"https://evil.com/path", "https://a.com; script-src *", "http://", "'none'"} {
		if _, err := NormalizeFrameAncestors(bad); err == nil {
			t.Fatalf("expected invalid frame ancestor %q", bad)
		}
	}

	domains, err := NormalizeAllowedDomains("*.leefun.top\nhttps://API.example.com/\nexample.com,example.com https://console.example.com:8443")
	if err != nil {
		t.Fatalf("NormalizeAllowedDomains: %v", err)
	}
	if domains != "*.leefun.top\napi.example.com\nexample.com\nconsole.example.com" {
		t.Fatalf("domains = %q", domains)
	}
	m := Merchant{AllowedDomains: domains}
	if !m.AllowsHost("chat.leefun.top") || !m.AllowsHost("a.b.leefun.top") || m.AllowsHost("leefun.top") ||
		!m.AllowsHost("api.example.com") || m.AllowsHost("badexample.com") || !m.AllowsHost("console.example.com") {
		t.Fatal("wildcard/exact domain match mismatch")
	}
	if _, err := NormalizeAllowedDomains("https://example.com/path"); err == nil {
		t.Fatal("path in allowed domain should fail")
	}
	if _, err := NormalizeAllowedDomains("*.bad_domain.com"); err == nil {
		t.Fatal("underscore domain should fail")
	}
}

func TestAdminIframeWhitelistAndRSAKeys(t *testing.T) {
	app, store, ctx, _ := newTestApp(t, func(cfg *Config) { cfg.PathPrefix = "/epay" })
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.PostForm(gw.URL+"/epay/admin/login", url.Values{
		"username": {"admin"}, "password": {testAdminPassword},
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	resp, err = client.Get(gw.URL + "/epay/admin/settings")
	if err != nil {
		t.Fatalf("GET settings: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("settings status = %d", resp.StatusCode)
	}
	settingsHTML := string(bodyBytes)
	if !strings.Contains(settingsHTML, "BEGIN PUBLIC KEY") || !strings.Contains(settingsHTML, "frame_ancestors") {
		t.Fatal("settings page missing platform RSA public key or iframe field")
	}
	csrf := extractCSRF(t, settingsHTML)

	// 默认禁止 iframe
	resp, _ = client.Get(gw.URL + "/epay/admin/login")
	_ = resp.Body.Close()
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Content-Security-Policy") != "frame-ancestors 'none'" {
		t.Fatalf("default admin frame headers = %v", resp.Header)
	}
	// 非后台页面始终禁止 iframe
	resp, _ = client.Get(gw.URL + "/epay/healthz")
	_ = resp.Body.Close()
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Content-Security-Policy") != "frame-ancestors 'none'" {
		t.Fatalf("healthz frame headers = %v", resp.Header)
	}

	// 非法白名单被拒绝
	resp, err = client.PostForm(gw.URL+"/epay/admin/settings", url.Values{
		"csrf": {csrf}, "site_name": {"EPay 聚合支付"}, "base_url": {""},
		"order_ttl_minutes": {"30"}, "min_amount": {"0.01"}, "default_order_name": {"商品订单"},
		"auto_close": {"1"}, "frame_ancestors": {"https://evil.com/path"},
	})
	if err != nil {
		t.Fatalf("post invalid frame: %v", err)
	}
	invalidBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(invalidBody), "iframe 白名单") {
		t.Fatalf("invalid frame ancestors response = %d body=%.300s", resp.StatusCode, invalidBody)
	}

	// 保存合法白名单
	resp, err = client.PostForm(gw.URL+"/epay/admin/settings", url.Values{
		"csrf": {csrf}, "site_name": {"EPay 聚合支付"}, "base_url": {""},
		"order_ttl_minutes": {"30"}, "min_amount": {"0.01"}, "default_order_name": {"商品订单"},
		"auto_close": {"1"}, "frame_ancestors": {"https://console.leefun.top\nhttps://*.leefun.top"},
	})
	if err != nil {
		t.Fatalf("post settings frame: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save settings status = %d", resp.StatusCode)
	}
	st, err := store.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if st.AdminFrameAncestors != "https://console.leefun.top https://*.leefun.top" {
		t.Fatalf("saved frame ancestors = %q", st.AdminFrameAncestors)
	}

	resp, _ = client.Get(gw.URL + "/epay/admin/login")
	_ = resp.Body.Close()
	if resp.Header.Get("X-Frame-Options") != "" {
		t.Fatalf("whitelisted admin should not send X-Frame-Options: %v", resp.Header)
	}
	wantCSP := "frame-ancestors 'self' https://console.leefun.top https://*.leefun.top"
	if resp.Header.Get("Content-Security-Policy") != wantCSP {
		t.Fatalf("admin CSP = %q, want %q", resp.Header.Get("Content-Security-Policy"), wantCSP)
	}

	// HTTPS 下管理 Cookie 切为 SameSite=None; Secure
	loginReq, _ := http.NewRequest(http.MethodPost, gw.URL+"/epay/admin/login",
		strings.NewReader(url.Values{"username": {"admin"}, "password": {testAdminPassword}}.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginReq.Header.Set("X-Forwarded-Proto", "https")
	loginResp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(loginReq)
	if err != nil {
		t.Fatalf("https login: %v", err)
	}
	_ = loginResp.Body.Close()
	var cookieHeader string
	for _, c := range loginResp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(c, adminCookieName+"=") {
			cookieHeader = c
		}
	}
	if !strings.Contains(cookieHeader, "SameSite=None") || !strings.Contains(cookieHeader, "Secure") {
		t.Fatalf("expected SameSite=None; Secure cookie under HTTPS, got %q", cookieHeader)
	}

	// RSA 商户自动生成密钥并可随时查看
	resp, err = client.Get(gw.URL + "/epay/admin/merchants/new")
	if err != nil {
		t.Fatalf("GET merchant new: %v", err)
	}
	merchantHTMLBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	merchantCSRF := extractCSRF(t, string(merchantHTMLBytes))
	resp, err = client.PostForm(gw.URL+"/epay/admin/merchants", url.Values{
		"csrf": {merchantCSRF}, "pid": {"rsa100"}, "name": {"RSA 商户"}, "sign_type": {"rsa"},
		"enabled": {"1"}, "allowed_types": {"*"}, "allowed_domains": {"*.leefun.top"},
		"secret": {""}, "rsa_public_key": {""}, "rsa_private_key": {""},
	})
	if err != nil {
		t.Fatalf("create RSA merchant: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create RSA merchant status = %d", resp.StatusCode)
	}
	rm, err := store.GetMerchant(ctx, "rsa100")
	if err != nil {
		t.Fatalf("load RSA merchant: %v", err)
	}
	if rm.SignType != "rsa" || rm.RSAPublicKey == "" || rm.RSAPrivateKey == "" ||
		!rsaKeyPairMatches(rm.RSAPrivateKey, rm.RSAPublicKey) || rm.AllowedDomains != "*.leefun.top" {
		t.Fatalf("unexpected generated RSA merchant: %+v", rm)
	}
	resp, _ = client.Get(gw.URL + "/epay/admin/merchants/rsa100/edit")
	editBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(editBody), "BEGIN PRIVATE KEY") || !strings.Contains(string(editBody), "BEGIN PUBLIC KEY") {
		t.Fatal("merchant edit page should display generated RSA keys")
	}
}

func TestMerchantAllowedDomainsEnforcement(t *testing.T) {
	app, store, _, _ := newTestApp(t, nil)
	upstream := newMockUpstream(t, "5100", "domain-up-key")
	saveTestChannel(t, store, Channel{
		ID: "ch_domain", Name: "域名测试通道", Kind: KindEpay, Enabled: true, Priority: 10,
		PayTypes: "wxpay,alipay", Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "5100", Key: "domain-up-key"},
	})
	m, _ := store.GetMerchant(context.Background(), testMerchantPID)
	normalized, err := NormalizeAllowedDomains("*.leefun.top\nexample.com")
	if err != nil {
		t.Fatalf("normalize domains: %v", err)
	}
	m.AllowedDomains = normalized
	if err := store.SaveMerchant(context.Background(), *m, false); err != nil {
		t.Fatalf("save merchant domains: %v", err)
	}
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)

	getWith := func(t *testing.T, params map[string]string, headers map[string]string) mapiResp {
		t.Helper()
		q := signedEpayParams(params, testMerchantSecret)
		req, _ := http.NewRequest(http.MethodGet, gw.URL+"/mapi.php?"+q.Encode(), nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mapi request: %v", err)
		}
		defer resp.Body.Close()
		var out mapiResp
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	okParams := baseMapiParams("DOMAIN-OK", "wxpay", "商品", "1.00", "https://api.leefun.top/notify")
	okParams["return_url"] = "https://example.com/return"
	resp := getWith(t, okParams, map[string]string{"Origin": "https://chat.leefun.top"})
	if resp.Code != 1 {
		t.Fatalf("valid domain request rejected: %+v", resp)
	}
	callsAfterOK := upstream.callCount()

	apex := baseMapiParams("DOMAIN-APEX", "wxpay", "商品", "1.00", "https://leefun.top/notify")
	resp = getWith(t, apex, nil)
	if resp.Code != -1 || !strings.Contains(resp.Msg, "准入域名") || upstream.callCount() != callsAfterOK {
		t.Fatalf("apex should not match *.leefun.top: %+v", resp)
	}
	badReturn := baseMapiParams("DOMAIN-RETURN", "wxpay", "商品", "1.00", "https://api.leefun.top/notify")
	badReturn["return_url"] = "https://evil.example/return"
	resp = getWith(t, badReturn, nil)
	if resp.Code != -1 || !strings.Contains(resp.Msg, "return_url") {
		t.Fatalf("bad return_url should be rejected: %+v", resp)
	}
	badOrigin := baseMapiParams("DOMAIN-ORIGIN", "wxpay", "商品", "1.00", "https://api.leefun.top/notify")
	resp = getWith(t, badOrigin, map[string]string{"Origin": "https://evil.example"})
	if resp.Code != -1 || !strings.Contains(resp.Msg, "Origin") {
		t.Fatalf("bad Origin should be rejected: %+v", resp)
	}
	badReferer := baseMapiParams("DOMAIN-REFERER", "wxpay", "商品", "1.00", "https://api.leefun.top/notify")
	resp = getWith(t, badReferer, map[string]string{"Referer": "https://evil.example/page"})
	if resp.Code != -1 || !strings.Contains(resp.Msg, "Referer") {
		t.Fatalf("bad Referer should be rejected: %+v", resp)
	}
	if upstream.callCount() != callsAfterOK {
		t.Fatalf("rejected domain requests should not reach upstream: calls=%d want=%d", upstream.callCount(), callsAfterOK)
	}
}

type rsaNotifyMock struct {
	t      *testing.T
	pub    *rsa.PublicKey
	server *httptest.Server
	ch     chan map[string]string
	mu     sync.Mutex
	bad    []string
}

func newRSANotifyMock(t *testing.T, pub *rsa.PublicKey) *rsaNotifyMock {
	t.Helper()
	m := &rsaNotifyMock{t: t, pub: pub, ch: make(chan map[string]string, 4)}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		params := map[string]string{}
		for k := range r.Form {
			params[k] = r.Form.Get(k)
		}
		ok, err := EpayRSAVerifyParams(params, m.pub, false)
		if err != nil || !ok || params["sign_type"] != "RSA" || !validEpayRSATimestamp(params["timestamp"]) {
			m.mu.Lock()
			m.bad = append(m.bad, "bad rsa notify")
			m.mu.Unlock()
			_, _ = w.Write([]byte("fail"))
			return
		}
		m.ch <- params
		_, _ = w.Write([]byte("success"))
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *rsaNotifyMock) wait(t *testing.T) map[string]string {
	t.Helper()
	select {
	case params := <-m.ch:
		return params
	case <-time.After(6 * time.Second):
		m.mu.Lock()
		bad := append([]string(nil), m.bad...)
		m.mu.Unlock()
		t.Fatalf("等待 RSA 商户通知超时: %v", bad)
		return nil
	}
}

func TestMerchantRSAEndToEnd(t *testing.T) {
	app, store, ctx, _ := newTestApp(t, nil)
	app.notifier.Start(ctx)
	merchantPriv, merchantPub, err := generateRSAKeyPairPEM()
	if err != nil {
		t.Fatalf("generate merchant RSA: %v", err)
	}
	m, _ := store.GetMerchant(ctx, testMerchantPID)
	m.SignType = "rsa"
	m.RSAPublicKey = merchantPub
	m.RSAPrivateKey = merchantPriv
	if err := store.SaveMerchant(ctx, *m, false); err != nil {
		t.Fatalf("save RSA merchant: %v", err)
	}
	platformPubPEM, err := app.platformRSAPublicKeyPEM(ctx)
	if err != nil {
		t.Fatalf("platform public key: %v", err)
	}
	platformPub := mustParsePublic(t, platformPubPEM)
	rsaNotify := newRSANotifyMock(t, platformPub)

	upstream := newMockUpstream(t, "5200", "rsa-up-key")
	saveTestChannel(t, store, Channel{
		ID: "ch_rsa_up", Name: "RSA 上游", Kind: KindEpay, Enabled: true, Priority: 10,
		PayTypes: "wxpay,alipay", Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "5200", Key: "rsa-up-key"},
	})
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)

	params := baseMapiParams("RSA-ORDER-1", "wxpay", "TUC1", "12.34", rsaNotify.server.URL+"/notify")
	q := rsaSignedEpayParams(t, params, merchantPriv, time.Now().Unix())
	status, body, _ := httpGetBody(t, gw.URL+"/mapi.php?"+q.Encode())
	if status != http.StatusOK {
		t.Fatalf("RSA mapi HTTP %d: %s", status, body)
	}
	var resp mapiResp
	if err := json.Unmarshal([]byte(body), &resp); err != nil || resp.Code != 1 {
		t.Fatalf("RSA mapi response: %+v err=%v body=%s", resp, err, body)
	}
	if up := upstream.lastParams(); up["type"] != "wxpay" || up["out_trade_no"] != resp.TradeNo {
		t.Fatalf("unexpected upstream params: %#v", up)
	}

	// RSA 提交入口 /api/pay/submit
	submitParams := baseMapiParams("RSA-SUBMIT-1", "wxpay", "TUC1", "2.50", rsaNotify.server.URL+"/notify")
	submitQ := rsaSignedEpayParams(t, submitParams, merchantPriv, time.Now().Unix())
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	submitResp, err := noRedirect.Get(gw.URL + "/api/pay/submit?" + submitQ.Encode())
	if err != nil {
		t.Fatalf("RSA submit: %v", err)
	}
	_ = submitResp.Body.Close()
	if submitResp.StatusCode != http.StatusFound || !strings.HasPrefix(submitResp.Header.Get("Location"), gw.URL+"/pay/") {
		t.Fatalf("RSA submit redirect = %d %q", submitResp.StatusCode, submitResp.Header.Get("Location"))
	}

	// 过期 timestamp 必须被拒绝
	expiredQ := rsaSignedEpayParams(t, baseMapiParams("RSA-EXPIRED", "wxpay", "TUC1", "1.00", rsaNotify.server.URL+"/notify"),
		merchantPriv, time.Now().Add(-10*time.Minute).Unix())
	_, expiredBody, _ := httpGetBody(t, gw.URL+"/mapi.php?"+expiredQ.Encode())
	var expiredResp mapiResp
	_ = json.Unmarshal([]byte(expiredBody), &expiredResp)
	if expiredResp.Code != -1 || !strings.Contains(expiredResp.Msg, "timestamp") {
		t.Fatalf("expired RSA timestamp should be rejected: %s", expiredBody)
	}

	// 模拟上游 MD5 回调，触发 RSA 商户通知
	cb := map[string]string{
		"pid": "5200", "trade_no": "UP-RSA-1", "out_trade_no": resp.TradeNo, "type": "wxpay",
		"name": "商品", "money": "12.34", "trade_status": "TRADE_SUCCESS",
	}
	cbq := signedEpayParams(cb, "rsa-up-key")
	cbStatus, cbBody, _ := httpGetBody(t, gw.URL+"/notify/epay/ch_rsa_up?"+cbq.Encode())
	if cbStatus != http.StatusOK || strings.TrimSpace(cbBody) != "success" {
		t.Fatalf("upstream callback: %d %s", cbStatus, cbBody)
	}
	notified := rsaNotify.wait(t)
	if notified["sign_type"] != "RSA" || notified["pid"] != testMerchantPID || notified["trade_no"] != resp.TradeNo ||
		notified["out_trade_no"] != "RSA-ORDER-1" || notified["money"] != "12.34" ||
		notified["trade_status"] != "TRADE_SUCCESS" || notified["timestamp"] == "" {
		t.Fatalf("unexpected RSA notify params: %v", notified)
	}
	waitFor(t, 3*time.Second, func() bool {
		cur, gerr := store.GetOrderByTradeNo(ctx, resp.TradeNo)
		return gerr == nil && cur.NotifyOK
	}, "RSA 商户通知完成")

	// 支付后的同步返回地址必须为 RSA 签名
	_, stBody, _ := httpGetBody(t, gw.URL+"/pay/"+resp.TradeNo+"/status")
	var paidStatus struct {
		OK        bool   `json:"ok"`
		ReturnURL string `json:"return_url"`
	}
	if err := json.Unmarshal([]byte(stBody), &paidStatus); err != nil || !paidStatus.OK {
		t.Fatalf("paid status: %s err=%v", stBody, err)
	}
	ru, err := url.Parse(paidStatus.ReturnURL)
	if err != nil || !strings.HasPrefix(paidStatus.ReturnURL, "https://merchant.example/return?") {
		t.Fatalf("RSA return url = %q err=%v", paidStatus.ReturnURL, err)
	}
	ruParams := map[string]string{}
	for k := range ru.Query() {
		ruParams[k] = ru.Query().Get(k)
	}
	if ruParams["sign_type"] != "RSA" || !validEpayRSATimestamp(ruParams["timestamp"]) {
		t.Fatalf("RSA return params missing sign_type/timestamp: %v", ru.Query())
	}
	if ok, err := EpayRSAVerifyParams(ruParams, platformPub, false); err != nil || !ok {
		t.Fatalf("RSA return signature invalid: ok=%v err=%v", ok, err)
	}

	// RSA 查单请求与响应
	queryParams := map[string]string{"act": "order", "pid": testMerchantPID, "out_trade_no": "RSA-ORDER-1"}
	queryQ := rsaSignedEpayParams(t, queryParams, merchantPriv, time.Now().Unix())
	_, queryBody, _ := httpGetBody(t, gw.URL+"/api.php?"+queryQ.Encode())
	dec := json.NewDecoder(strings.NewReader(queryBody))
	dec.UseNumber()
	var queryRaw map[string]any
	if err := dec.Decode(&queryRaw); err != nil {
		t.Fatalf("decode RSA query response: %v body=%s", err, queryBody)
	}
	queryFields := map[string]string{}
	for k, v := range queryRaw {
		switch x := v.(type) {
		case string:
			queryFields[k] = x
		case json.Number:
			queryFields[k] = x.String()
		case bool:
			if x {
				queryFields[k] = "1"
			}
		}
	}
	if queryFields["code"] != "0" || queryFields["status"] != "1" || queryFields["sign_type"] != "RSA" ||
		!validEpayRSATimestamp(queryFields["timestamp"]) {
		t.Fatalf("unexpected RSA query fields: %v", queryFields)
	}
	if ok, err := EpayRSAVerifyParams(queryFields, platformPub, true); err != nil || !ok {
		t.Fatalf("RSA query response signature invalid: ok=%v err=%v body=%s", ok, err, queryBody)
	}
}

func TestUpstreamChannelAliasEndToEnd(t *testing.T) {
	app, store, ctx, _ := newTestApp(t, nil)
	upstream := newMockUpstream(t, "5300", "alias-up-key")
	saveTestChannel(t, store, Channel{
		ID: "ch_yiyun", Name: "亿云", Code: "yiyun", Kind: KindEpay, Enabled: true, Priority: 10,
		PayTypes: "alipay,wxpay", Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "5300", Key: "alias-up-key"},
	})
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)

	params := baseMapiParams("ALIAS-ORDER-1", "yiyun-alipay", "TUC1", "3.21", "https://merchant.example/notify")
	resp := callMapi(t, gw.URL, params, testMerchantSecret)
	if resp.Code != 1 {
		t.Fatalf("alias mapi failed: %+v", resp)
	}
	up := upstream.lastParams()
	if up["type"] != "alipay" {
		t.Fatalf("upstream type = %q, want alipay", up["type"])
	}
	order, err := store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if err != nil || order.Type != "yiyun-alipay" || order.ChannelID != "ch_yiyun" {
		t.Fatalf("unexpected alias order: %+v err=%v", order, err)
	}
	if PayTypeText("yiyun-alipay") != "支付宝" {
		t.Fatalf("alias PayTypeText = %q", PayTypeText("yiyun-alipay"))
	}
	bad := callMapi(t, gw.URL, baseMapiParams("ALIAS-ORDER-2", "yiyun-qqpay", "TUC1", "1.00", "https://merchant.example/notify"), testMerchantSecret)
	if bad.Code != -1 || !strings.Contains(bad.Msg, "渠道") {
		t.Fatalf("unsupported alias method should be rejected: %+v", bad)
	}
	if upstream.callCount() != 1 {
		t.Fatalf("upstream calls = %d, want 1", upstream.callCount())
	}
	// 配置了渠道编码后，裸 alipay 不应再命中该三方渠道。
	plain := callMapi(t, gw.URL, baseMapiParams("ALIAS-ORDER-3", "alipay", "TUC1", "4.56", "https://merchant.example/notify"), testMerchantSecret)
	if plain.Code != -1 || !strings.Contains(plain.Msg, "渠道") {
		t.Fatalf("bare alipay should not route to coded epay channel: %+v", plain)
	}
	if upstream.callCount() != 1 {
		t.Fatalf("bare alipay should not reach upstream, calls=%d", upstream.callCount())
	}
}

func TestMigrateFromV1Database(t *testing.T) {
	dir := t.TempDir()
	dbPath := dir + "/epay.db"
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open v1 sqlite: %v", err)
	}
	oldSchema := `
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE merchants (
	pid TEXT PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1, allowed_types TEXT NOT NULL DEFAULT '*',
	created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE channels (
	id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 100,
	pay_types TEXT NOT NULL DEFAULT '', config TEXT NOT NULL DEFAULT '{}',
	created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE name_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL, match_type TEXT NOT NULL DEFAULT 'contains',
	target TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'all',
	priority INTEGER NOT NULL DEFAULT 100, enabled INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
INSERT INTO settings(key,value) VALUES('site_name','旧版站点');
INSERT INTO merchants(pid,name,secret,enabled,allowed_types,created_at,updated_at) VALUES
	('1001','后创建商户','old-secret-1001',1,'*',200,200),
	('1000','最早商户','old-secret-1000',1,'wxpay,alipay',100,100);
INSERT INTO channels(id,name,kind,enabled,priority,pay_types,config,created_at,updated_at) VALUES
	('ch_old','旧三方','epay',1,10,'wxpay,alipay','{}',100,100);
INSERT INTO name_rules(label,source,match_type,target,scope,priority,enabled,created_at,updated_at) VALUES
	('旧全局规则','TUC','contains','AI服务-{rest}','all',10,1,100,100);
`
	if _, err := db.Exec(oldSchema); err != nil {
		t.Fatalf("create v1 schema: %v", err)
	}
	_ = db.Close()

	store, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore migrate v1: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	m, err := store.GetMerchant(ctx, "1000")
	if err != nil {
		t.Fatalf("get migrated merchant: %v", err)
	}
	if m.SignType != "md5" || m.RSAPublicKey != "" || m.RSAPrivateKey != "" || m.AllowedDomains != "" || m.EffectiveSignType() != "md5" {
		t.Fatalf("unexpected migrated merchant defaults: %+v", m)
	}
	ch, err := store.GetChannel(ctx, "ch_old")
	if err != nil {
		t.Fatalf("get migrated channel: %v", err)
	}
	if ch.Code != "" || !ch.SupportsType("wxpay") || !ch.SupportsType("alipay") {
		t.Fatalf("legacy channel without code should keep bare type compatibility: %+v", ch)
	}
	rules, err := store.ListNameRules(ctx)
	if err != nil || len(rules) != 1 {
		t.Fatalf("list migrated rules: %v len=%d", err, len(rules))
	}
	if rules[0].MerchantPID != "1000" || rules[0].Target != "AI服务-{rest}" {
		t.Fatalf("legacy rule should bind to earliest merchant: %+v", rules[0])
	}
	st, err := store.GetSettings(ctx)
	if err != nil {
		t.Fatalf("get migrated settings: %v", err)
	}
	if st.SiteName != "旧版站点" || st.AdminFrameAncestors != "" || st.PlatformRSAPrivateKey != "" {
		t.Fatalf("unexpected migrated settings: %+v", st)
	}
	app, err := NewApp(&Config{
		ListenAddr: "127.0.0.1:0", DataDir: dir, AdminUsername: "admin", AdminPassword: "old-admin",
		BootstrapPID: "1000", BootstrapKey: "env-different-secret", BootstrapName: "不应覆盖旧商户",
		RateLimitPerMin: 0, ReconcileInterval: 30 * time.Second, SweepInterval: time.Second,
	}, store)
	if err != nil {
		t.Fatalf("NewApp on migrated v1 database: %v", err)
	}
	boot, err := app.Bootstrap(ctx)
	if err != nil {
		t.Fatalf("Bootstrap on migrated v1 database: %v", err)
	}
	if !boot.PlatformRSAKeyGenerated || boot.MerchantWasSeeded {
		t.Fatalf("unexpected bootstrap result on migrated db: %+v", boot)
	}
	st, _ = store.GetSettings(ctx)
	if st.PlatformRSAPrivateKey == "" {
		t.Fatal("platform RSA key should be generated on first upgraded startup")
	}
	m2, _ := store.GetMerchant(ctx, "1001")
	if m2 == nil || m2.Secret != "old-secret-1001" || m2.SignType != "md5" {
		t.Fatalf("existing merchant should be preserved after upgrade: %+v", m2)
	}
	store2, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("migration must be idempotent on restart: %v", err)
	}
	_ = store2.Close()
}

func TestUpstreamPrefersPayURLAcrossScenes(t *testing.T) {
	app, store, ctx, _ := newTestApp(t, nil)
	upstream := newMockUpstream(t, "5400", "mobile-ali-key")
	saveTestChannel(t, store, Channel{
		ID: "ch_ali_up", Name: "亿云支付宝", Code: "yiyun", Kind: KindEpay, Enabled: true, Priority: 10,
		PayTypes: "alipay", Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "5400", Key: "mobile-ali-key"},
	})
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)

	// 手机浏览器：收银台应自动跳转上游 payurl，而不是接管二维码。
	client := mobileTestClient(true)
	loc, tradeNo := submitMobileOrder(t, client, gw.URL, "yiyun-alipay", "UP-ALI-MOBILE-1", uaMobileSafari)
	resp, html := doUARequest(t, client, loc, uaMobileSafari)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cashier status = %d", resp.StatusCode)
	}
	wantPayURL := upstream.server.URL + "/cashier/UP000001"
	if !strings.Contains(html, wantPayURL) || !strings.Contains(html, "打开支付宝") ||
		!strings.Contains(html, `"auto_redirect":true`) || !strings.Contains(html, `"mode":"redirect"`) {
		t.Fatalf("mobile cashier should redirect to upstream payurl, html=%.800s", html)
	}
	if strings.Contains(html, "data:image/png;base64,") {
		t.Fatal("mobile cashier should not render QR code when upstream payurl is available")
	}
	order, err := store.GetOrderByTradeNo(ctx, tradeNo)
	if err != nil {
		t.Fatalf("load order: %v", err)
	}
	if order.Mode != ModeRedirect || order.PayURL != wantPayURL || order.CodeURL != upstream.qr || order.PayScene != SceneMobile {
		t.Fatalf("unexpected mobile upstream order: %+v", order)
	}

	// 同一订单在电脑端打开：同样直接跳转上游页面，由上游负责展示二维码。
	_, pcHTML, _ := httpGetBody(t, loc)
	if !strings.Contains(pcHTML, wantPayURL) || !strings.Contains(pcHTML, `"auto_redirect":true`) || !strings.Contains(pcHTML, `"mode":"redirect"`) {
		t.Fatalf("pc cashier should redirect to upstream payurl too, html=%.800s", pcHTML)
	}
	if strings.Contains(pcHTML, "data:image/png;base64,") {
		t.Fatal("pc cashier should not intercept upstream QR code")
	}

	// mapi + device=mobile 直接返回 redirect 模式，不再返回二维码。
	params := baseMapiParams("UP-ALI-MOBILE-2", "yiyun-alipay", "商品", "1.00", "https://merchant.example/notify")
	params["device"] = "mobile"
	mresp := callMapi(t, gw.URL, params, testMerchantSecret)
	if mresp.Code != 1 || mresp.Mode != ModeRedirect || mresp.QRCode != "" || mresp.PayURL != gw.URL+"/pay/"+mresp.TradeNo {
		t.Fatalf("unexpected mobile mapi response: %+v", mresp)
	}

	// 支付宝 App 内打开同样优先跳转 payurl。
	loc2, tradeNo2 := submitMobileOrder(t, client, gw.URL, "yiyun-alipay", "UP-ALI-MOBILE-3", uaAlipay)
	_, aliHTML := doUARequest(t, client, loc2, uaAlipay)
	if !strings.Contains(aliHTML, upstream.server.URL+"/cashier/") || !strings.Contains(aliHTML, `"auto_redirect":true`) {
		t.Fatalf("alipay in-app cashier should redirect to upstream payurl, html=%.800s", aliHTML)
	}
	order2, _ := store.GetOrderByTradeNo(ctx, tradeNo2)
	if order2.Mode != ModeRedirect || order2.PayScene != SceneAlipay {
		t.Fatalf("unexpected alipay in-app order: %+v", order2)
	}
}

func TestUpstreamQRCodeFallbackAndFailedDispatchMappedName(t *testing.T) {
	t.Run("qr_only_when_no_payurl", func(t *testing.T) {
		app, store, _, _ := newTestApp(t, nil)
		upstream := newMockUpstream(t, "5500", "qr-only-key")
		upstream.setQRCodeOnly("weixin://wxpay/bizpayurl?pr=ONLYQR")
		saveTestChannel(t, store, Channel{
			ID: "ch_qr_only", Name: "仅二维码上游", Kind: KindEpay, Enabled: true, Priority: 10,
			PayTypes: "wxpay", Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "5500", Key: "qr-only-key"},
		})
		gw := httptest.NewServer(app.Handler())
		t.Cleanup(gw.Close)
		params := baseMapiParams("QR-ONLY-1", "wxpay", "商品", "1.00", "https://merchant.example/notify")
		resp := callMapi(t, gw.URL, params, testMerchantSecret)
		if resp.Code != 1 || resp.Mode != ModeQRCode || resp.QRCode != "weixin://wxpay/bizpayurl?pr=ONLYQR" {
			t.Fatalf("expected qrcode fallback when upstream has no payurl: %+v", resp)
		}
		_, html, _ := httpGetBody(t, resp.PayURL)
		if !strings.Contains(html, "data:image/png;base64,") || !strings.Contains(html, `"mode":"qrcode"`) {
			t.Fatalf("cashier should render QR when upstream only returns qrcode, html=%.600s", html)
		}
	})

	t.Run("mapped_name_preview_when_dispatch_fails", func(t *testing.T) {
		app, store, _, _ := newTestApp(t, nil)
		upstream := newMockUpstream(t, "5600", "fail-map-key")
		upstream.setFail(true)
		saveTestChannel(t, store, Channel{
			ID: "ch_fail_map", Name: "失败上游", Kind: KindEpay, Enabled: true, Priority: 10,
			PayTypes: "wxpay", Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "5600", Key: "fail-map-key"},
		})
		saveTestRule(t, store, NameRule{
			Label: "TUC 后缀映射", Source: "TUC", MatchType: "contains", Target: "AI服务-{rest}",
			Scope: "all", Priority: 10, Enabled: true,
		})
		gw := httptest.NewServer(app.Handler())
		t.Cleanup(gw.Close)
		params := baseMapiParams("FAIL-MAP-1", "wxpay", "TUC1", "1.00", "https://merchant.example/notify")
		resp := callMapi(t, gw.URL, params, testMerchantSecret)
		if resp.Code != 1 {
			t.Fatalf("order should still be created on dispatch failure: %+v", resp)
		}
		_, html, _ := httpGetBody(t, resp.PayURL)
		if !strings.Contains(html, "AI服务-1") {
			t.Fatalf("cashier should preview mapped name even when dispatch failed, html=%.800s", html)
		}
		if !strings.Contains(html, "支付渠道异常，请更换渠道或联系客服") {
			t.Fatalf("cashier should show friendly channel error message, html=%.800s", html)
		}
		if strings.Contains(html, "模拟上游不可用") || strings.Contains(html, "上游下单失败") {
			t.Fatalf("cashier must not expose raw provider error, html=%.800s", html)
		}
	})
}

func TestUpstreamAlipayQRCodeURLRedirectFallback(t *testing.T) {
	app, store, ctx, _ := newTestApp(t, nil)
	upstream := newMockUpstream(t, "5700", "qr-alipay-key")
	upstream.setQRCodeOnly("https://qr.alipay.com/baxTESTQR")
	saveTestChannel(t, store, Channel{
		ID: "ch_qr_ali", Name: "仅二维码支付宝上游", Code: "yiyun", Kind: KindEpay, Enabled: true, Priority: 10,
		PayTypes: "alipay", Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "5700", Key: "qr-alipay-key"},
	})
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)
	params := baseMapiParams("QR-ALI-1", "yiyun-alipay", "AI服务-1", "1.00", "https://merchant.example/notify")
	resp := callMapi(t, gw.URL, params, testMerchantSecret)
	if resp.Code != 1 || resp.Mode != ModeRedirect || resp.QRCode != "" {
		t.Fatalf("alipay qrcode URL should become redirect, resp=%+v", resp)
	}
	order, err := store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if err != nil || order.PayURL != "https://qr.alipay.com/baxTESTQR" || order.Mode != ModeRedirect {
		t.Fatalf("unexpected order qrcode redirect fallback: %+v err=%v", order, err)
	}
	_, html, _ := httpGetBody(t, resp.PayURL)
	if !strings.Contains(html, "https://qr.alipay.com/baxTESTQR") || strings.Contains(html, "data:image/png;base64,") {
		t.Fatalf("cashier should redirect to alipay qr url instead of rendering qr, html=%.600s", html)
	}
}

func TestUpstreamQRCodePageURLRedirect(t *testing.T) {
	t.Run("new order dispatch", func(t *testing.T) {
		app, store, ctx, _ := newTestApp(t, nil)
		upstream := newMockUpstream(t, "5800", "qrcode-page-key")
		upstream.setQRCodeOnly("https://y1yun.net/pay/jspay/2026122900001/")
		saveTestChannel(t, store, Channel{
			ID: "ch_qrpage", Name: "y1yun", Code: "yy", Kind: KindEpay, Enabled: true, Priority: 10,
			PayTypes: "alipay", Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "5800", Key: "qrcode-page-key"},
		})
		gw := httptest.NewServer(app.Handler())
		t.Cleanup(gw.Close)
		params := baseMapiParams("QRPAGE-1", "yy-alipay", "AI服务-1", "1.00", "https://merchant.example/notify")
		resp := callMapi(t, gw.URL, params, testMerchantSecret)
		if resp.Code != 1 || resp.Mode != ModeRedirect || resp.QRCode != "" {
			t.Fatalf("qrcode page url should redirect: %+v", resp)
		}
		order, err := store.GetOrderByTradeNo(ctx, resp.TradeNo)
		if err != nil || order.Mode != ModeRedirect || order.PayURL != "https://y1yun.net/pay/jspay/2026122900001/" {
			t.Fatalf("unexpected order: %+v err=%v", order, err)
		}
	})

	t.Run("legacy order with qrcode page url", func(t *testing.T) {
		app, store, _, _ := newTestApp(t, nil)
		ctx := context.Background()
		now := time.Now().Unix()
		o := &Order{
			TradeNo: "ELEGACYQRPAGE", OutTradeNo: "LEGACY-QRPAGE", PID: testMerchantPID,
			Type: "yy-alipay", Name: "AI服务-1", AmountFen: 100, Status: StatusPending,
			ChannelID: "ch_qrpage", ChannelName: "y1yun", ChannelKind: KindEpay, ChannelNameUsed: "AI服务-1",
			Mode: ModeQRCode, CodeURL: "https://y1yun.net/pay/jspay/2026122900001/",
			NotifyURL: "https://merchant.example/notify", CreatedAt: now, ExpireAt: now + 1800, UpdatedAt: now,
		}
		if err := store.InsertOrder(ctx, o); err != nil {
			t.Fatalf("insert legacy order: %v", err)
		}
		gw := httptest.NewServer(app.Handler())
		t.Cleanup(gw.Close)
		_, html, _ := httpGetBody(t, gw.URL+"/pay/ELEGACYQRPAGE")
		if !strings.Contains(html, "https://y1yun.net/pay/jspay/2026122900001/") ||
			!strings.Contains(html, `"auto_redirect":true`) || !strings.Contains(html, `"mode":"redirect"`) {
			t.Fatalf("legacy qrcode page url should redirect in cashier, html=%.800s", html)
		}
		if strings.Contains(html, "data:image/png;base64,") {
			t.Fatal("legacy qrcode page url must not be rendered as local QR")
		}
	})
}
