package main

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func extractCSRF(t *testing.T, body string) string {
	t.Helper()
	re := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("csrf token not found in page")
	}
	return m[1]
}

func TestAdminAuthCSRFAndConfigForms(t *testing.T) {
	app, store, _, _ := newTestApp(t, func(cfg *Config) {
		cfg.PathPrefix = "/epay"
		cfg.AdminPassword = testAdminPassword
	})
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)

	// 前缀之外不提供路由
	if status, _, _ := httpGetBody(t, gw.URL+"/healthz"); status != http.StatusNotFound {
		t.Fatalf("healthz outside prefix = %d, want 404", status)
	}
	if status, body, _ := httpGetBody(t, gw.URL+"/epay/healthz"); status != http.StatusOK || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("healthz inside prefix = %d body=%s", status, body)
	}

	noRedirect := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := noRedirect.Get(gw.URL + "/epay/admin/orders")
	if err != nil {
		t.Fatalf("GET protected page: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/epay/admin/login" {
		t.Fatalf("unauthenticated admin redirect = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// 错误密码
	resp, err = client.PostForm(gw.URL+"/epay/admin/login", url.Values{
		"username": {"admin"}, "password": {"wrong-password"},
	})
	if err != nil {
		t.Fatalf("login wrong: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(bodyBytes), "用户名或密码不正确") {
		t.Fatalf("wrong login = %d body=%s", resp.StatusCode, bodyBytes)
	}

	// 正确登录
	resp, err = client.PostForm(gw.URL+"/epay/admin/login", url.Values{
		"username": {"admin"}, "password": {testAdminPassword},
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "概览") {
		t.Fatalf("login success page = %d body=%.200s", resp.StatusCode, bodyBytes)
	}

	// 获取 CSRF
	resp, err = client.Get(gw.URL + "/epay/admin/rules/new")
	if err != nil {
		t.Fatalf("GET rule form: %v", err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rule form = %d", resp.StatusCode)
	}
	csrf := extractCSRF(t, string(bodyBytes))

	// 缺少 CSRF 的 POST 必须被拒绝
	resp, err = client.PostForm(gw.URL+"/epay/admin/rules", url.Values{
		"label": {"无令牌"}, "source": {"X"}, "match_type": {"contains"}, "target": {"Y"},
		"scope": {"all"}, "priority": {"10"}, "enabled": {"1"},
	})
	if err != nil {
		t.Fatalf("POST without csrf: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without csrf = %d, want 403", resp.StatusCode)
	}

	// 带 CSRF 创建映射规则
	resp, err = client.PostForm(gw.URL+"/epay/admin/rules", url.Values{
		"csrf": {csrf}, "label": {"后台映射"}, "source": {"TUC1"}, "match_type": {"contains"},
		"target": {"AI 服务费 ¥{money}"}, "merchant_pid": {testMerchantPID}, "scope": {"all"}, "priority": {"10"}, "enabled": {"1"},
	})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "后台映射") {
		t.Fatalf("create rule result = %d body=%.300s", resp.StatusCode, bodyBytes)
	}
	rules, err := store.ListNameRules(context.Background())
	if err != nil || len(rules) != 1 || rules[0].Source != "TUC1" || rules[0].Target != "AI 服务费 ¥{money}" || rules[0].Priority != 10 || !rules[0].Enabled {
		t.Fatalf("unexpected saved rules: %+v err=%v", rules, err)
	}

	// 无效渠道表单回显错误
	resp, err = client.PostForm(gw.URL+"/epay/admin/channels", url.Values{
		"csrf": {csrf}, "kind": {"epay"}, "name": {""}, "priority": {"10"}, "enabled": {"1"},
		"pay_types": {"wxpay,alipay"}, "gateway_url": {"https://pay.example.com/mapi.php"},
		"upstream_pid": {"8888"}, "upstream_key": {"abcdefgh"},
	})
	if err != nil {
		t.Fatalf("invalid channel: %v", err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(bodyBytes), "请填写渠道名称") {
		t.Fatalf("invalid channel response = %d body=%.300s", resp.StatusCode, bodyBytes)
	}

	// 有效三方易支付渠道（网关自动去掉 /mapi.php，支付方式自动排序）
	resp, err = client.PostForm(gw.URL+"/epay/admin/channels", url.Values{
		"csrf": {csrf}, "kind": {"epay"}, "name": {"后台创建通道"}, "priority": {"7"}, "enabled": {"1"},
		"pay_types": {"wxpay, alipay"}, "gateway_url": {"https://pay.example.com/mapi.php"},
		"upstream_pid": {"8888"}, "upstream_key": {"abcdefgh"},
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "后台创建通道") {
		t.Fatalf("create channel result = %d body=%.300s", resp.StatusCode, bodyBytes)
	}
	channels, err := store.ListChannels(context.Background())
	if err != nil || len(channels) != 1 {
		t.Fatalf("unexpected channels: %+v err=%v", channels, err)
	}
	ch := channels[0]
	if ch.Name != "后台创建通道" || ch.Kind != KindEpay || !ch.Enabled || ch.Priority != 7 ||
		ch.PayTypes != "alipay,wxpay" || ch.Config.GatewayURL != "https://pay.example.com" ||
		ch.Config.PID != "8888" || ch.Config.Key != "abcdefgh" {
		t.Fatalf("unexpected saved channel: %+v", ch)
	}

	// 渠道编辑页不直接回显密钥、私钥
	resp, err = client.Get(gw.URL + "/epay/admin/channels/" + ch.ID + "/edit")
	if err != nil {
		t.Fatalf("GET channel edit: %v", err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("channel edit = %d", resp.StatusCode)
	}
	if strings.Contains(string(bodyBytes), "abcdefgh") {
		t.Fatal("channel edit page must not echo stored secret key")
	}
	if !strings.Contains(string(bodyBytes), "已配置，留空保持不变") {
		t.Fatal("channel edit page should indicate secret is configured")
	}
}

func TestAdminWeChatMobileFields(t *testing.T) {
	app, store, _, _ := newTestApp(t, func(cfg *Config) {
		cfg.PathPrefix = "/epay"
		cfg.AdminPassword = testAdminPassword
	})
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.PostForm(gw.URL+"/epay/admin/login", url.Values{
		"username": {"admin"}, "password": {testAdminPassword},
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	_ = resp.Body.Close()
	resp, err = client.Get(gw.URL + "/epay/admin/channels/new?kind=wechat")
	if err != nil {
		t.Fatalf("GET wechat channel form: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wechat channel form = %d", resp.StatusCode)
	}
	csrf := extractCSRF(t, string(bodyBytes))
	merchantPriv, _ := generateTestRSA(t)
	_, platformPub := generateTestRSA(t)
	const mpSecret = "mp-admin-secret-value"
	resp, err = client.PostForm(gw.URL+"/epay/admin/channels", url.Values{
		"csrf": {csrf}, "kind": {"wechat"}, "name": {"微信 JSAPI 渠道"}, "priority": {"5"}, "enabled": {"1"},
		"app_id": {"wx_app_admin"}, "mch_id": {"1900000002"}, "serial_no": {"SERIAL456"},
		"private_key": {merchantPriv}, "platform_public_key": {platformPub},
		"api_v3_key": {"12345678901234567890123456789012"}, "mp_secret": {mpSecret},
	})
	if err != nil {
		t.Fatalf("create wechat channel: %v", err)
	}
	bodyBytes, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "微信 JSAPI 渠道") {
		t.Fatalf("create wechat channel result = %d body=%.300s", resp.StatusCode, bodyBytes)
	}
	channels, err := store.ListChannels(context.Background())
	if err != nil || len(channels) != 1 {
		t.Fatalf("unexpected channels: %+v err=%v", channels, err)
	}
	ch := channels[0]
	if ch.Kind != KindWechat || ch.PayTypes != "wxpay" || ch.Config.MPSecret != mpSecret || ch.Config.AppID != "wx_app_admin" {
		t.Fatalf("unexpected saved wechat channel: %+v", ch)
	}
	for _, page := range []string{"/epay/admin/channels", "/epay/admin/channels/" + ch.ID + "/edit"} {
		resp, err = client.Get(gw.URL + page)
		if err != nil {
			t.Fatalf("GET %s: %v", page, err)
		}
		bodyBytes, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || strings.Contains(string(bodyBytes), mpSecret) {
			t.Fatalf("page %s must not echo MP AppSecret, status=%d", page, resp.StatusCode)
		}
	}
}
