package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testMerchantPID    = "1000"
	testMerchantSecret = "merchant-secret-key"
	testAdminPassword  = "test-admin-pass"
)

func newTestApp(t *testing.T, mutate func(*Config)) (*App, *Store, context.Context, context.CancelFunc) {
	t.Helper()
	cfg := &Config{
		ListenAddr:        "127.0.0.1:0",
		DataDir:           t.TempDir(),
		PathPrefix:        "",
		BaseURL:           "",
		AdminUsername:     "admin",
		AdminPassword:     testAdminPassword,
		RateLimitPerMin:   0,
		ReconcileInterval: 30 * time.Second,
		SweepInterval:     time.Second,
		BootstrapPID:      testMerchantPID,
		BootstrapKey:      testMerchantSecret,
		BootstrapName:     "测试商户",
	}
	if mutate != nil {
		mutate(cfg)
	}
	store, err := OpenStore(cfg.DataDir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	app, err := NewApp(cfg, store)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		app.notifier.Wait()
		_ = store.Close()
	})
	if _, err := app.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	return app, store, ctx, cancel
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("等待条件超时：%s", msg)
}

func generateTestRSA(t *testing.T) (privatePEM, publicPEM string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	privatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	publicPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	return privatePEM, publicPEM
}

func mustParsePrivate(t *testing.T, pemText string) *rsa.PrivateKey {
	t.Helper()
	key, err := ParseRSAPrivateKey(pemText)
	if err != nil {
		t.Fatalf("ParseRSAPrivateKey: %v", err)
	}
	return key
}

func mustParsePublic(t *testing.T, pemText string) *rsa.PublicKey {
	t.Helper()
	key, err := ParseRSAPublicKey(pemText)
	if err != nil {
		t.Fatalf("ParseRSAPublicKey: %v", err)
	}
	return key
}

func saveTestChannel(t *testing.T, store *Store, ch Channel) {
	t.Helper()
	now := time.Now().Unix()
	if ch.CreatedAt == 0 {
		ch.CreatedAt = now
	}
	if ch.UpdatedAt == 0 {
		ch.UpdatedAt = now
	}
	if err := store.SaveChannel(context.Background(), ch, true); err != nil {
		t.Fatalf("SaveChannel %s: %v", ch.ID, err)
	}
}

func saveTestRule(t *testing.T, store *Store, rule NameRule) int64 {
	t.Helper()
	now := time.Now().Unix()
	if rule.CreatedAt == 0 {
		rule.CreatedAt = now
	}
	if rule.UpdatedAt == 0 {
		rule.UpdatedAt = now
	}
	if rule.MatchType == "" {
		rule.MatchType = "contains"
	}
	if rule.MerchantPID == "" {
		rule.MerchantPID = testMerchantPID
	}
	if rule.Scope == "" {
		rule.Scope = "all"
	}
	if err := store.CreateNameRule(context.Background(), &rule); err != nil {
		t.Fatalf("CreateNameRule: %v", err)
	}
	return rule.ID
}

func signedEpayParams(params map[string]string, key string) url.Values {
	clone := make(map[string]string, len(params)+2)
	for k, v := range params {
		clone[k] = v
	}
	clone["sign_type"] = "MD5"
	clone["sign"] = EpaySign(clone, key)
	q := url.Values{}
	for k, v := range clone {
		q.Set(k, v)
	}
	return q
}

// mockUpstream 模拟标准彩虹易支付平台。
type mockUpstream struct {
	t              *testing.T
	pid            string
	key            string
	server         *httptest.Server
	mu             sync.Mutex
	fail           bool
	calls          int
	last           map[string]string
	qr             string
	payURL         string
	payURLDisabled bool
	seq            int
	orders         map[string]*mockUpstreamOrder
}

type mockUpstreamOrder struct {
	tradeNo string
	money   string
	name    string
	typ     string
	paid    bool
}

func newMockUpstream(t *testing.T, pid, key string) *mockUpstream {
	t.Helper()
	m := &mockUpstream{t: t, pid: pid, key: key, qr: "weixin://wxpay/bizpayurl?pr=MOCKQR", orders: map[string]*mockUpstreamOrder{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/mapi.php", m.handleMapi)
	mux.HandleFunc("/api.php", m.handleAPI)
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockUpstream) setFail(v bool) {
	m.mu.Lock()
	m.fail = v
	m.mu.Unlock()
}

func (m *mockUpstream) setQRPay(qr, payURL string) {
	m.mu.Lock()
	m.qr = qr
	m.payURL = payURL
	m.payURLDisabled = false
	m.mu.Unlock()
}

func (m *mockUpstream) setQRCodeOnly(qr string) {
	m.mu.Lock()
	m.qr = qr
	m.payURL = ""
	m.payURLDisabled = true
	m.mu.Unlock()
}

func (m *mockUpstream) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func (m *mockUpstream) lastParams() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.last))
	for k, v := range m.last {
		out[k] = v
	}
	return out
}

func (m *mockUpstream) handleMapi(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	params := map[string]string{}
	for k := range r.Form {
		params[k] = r.Form.Get(k)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	m.last = params
	if !EpayVerify(params, m.key) {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "签名错误"})
		return
	}
	if m.fail {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "模拟上游不可用"})
		return
	}
	if strings.TrimSpace(params["out_trade_no"]) == "" {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "缺少订单号"})
		return
	}
	m.seq++
	tradeNo := fmt.Sprintf("UP%06d", m.seq)
	m.orders[params["out_trade_no"]] = &mockUpstreamOrder{
		tradeNo: tradeNo, money: params["money"], name: params["name"], typ: params["type"],
	}
	resp := map[string]any{
		"code": 1, "msg": "success", "trade_no": tradeNo,
	}
	if m.qr != "" {
		resp["qrcode"] = m.qr
	}
	if !m.payURLDisabled {
		payURL := m.server.URL + "/cashier/" + tradeNo
		if m.payURL != "" {
			payURL = m.payURL
		}
		resp["payurl"] = payURL
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *mockUpstream) handleAPI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("pid") != m.pid || q.Get("key") != m.key {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "商户不存在"})
		return
	}
	outNo := q.Get("out_trade_no")
	m.mu.Lock()
	o := m.orders[outNo]
	m.mu.Unlock()
	if o == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": -1, "msg": "订单不存在"})
		return
	}
	status := 0
	if o.paid {
		status = 1
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code": 1, "msg": "success", "trade_no": o.tradeNo, "out_trade_no": outNo,
		"type": o.typ, "name": o.name, "money": o.money, "status": status,
	})
}

func (m *mockUpstream) markOrderPaid(outTradeNo string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if o := m.orders[outTradeNo]; o != nil {
		o.paid = true
	}
}

// mockMerchantNotify 模拟业务系统接收商户异步通知。
type mockMerchantNotify struct {
	t      *testing.T
	secret string
	server *httptest.Server
	ch     chan url.Values
	mu     sync.Mutex
	bad    []string
}

func newMockMerchantNotify(t *testing.T, secret string) *mockMerchantNotify {
	t.Helper()
	m := &mockMerchantNotify{t: t, secret: secret, ch: make(chan url.Values, 32)}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		vals := url.Values{}
		params := map[string]string{}
		for k := range r.Form {
			v := r.Form.Get(k)
			vals.Set(k, v)
			params[k] = v
		}
		if !EpayVerify(params, m.secret) {
			m.mu.Lock()
			m.bad = append(m.bad, "bad sign")
			m.mu.Unlock()
			_, _ = w.Write([]byte("fail"))
			return
		}
		select {
		case m.ch <- vals:
		default:
		}
		_, _ = w.Write([]byte("success"))
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockMerchantNotify) notifyURL() string { return m.server.URL + "/notify" }

func (m *mockMerchantNotify) wait(t *testing.T) url.Values {
	t.Helper()
	select {
	case v := <-m.ch:
		return v
	case <-time.After(5 * time.Second):
		m.mu.Lock()
		bad := append([]string(nil), m.bad...)
		m.mu.Unlock()
		t.Fatalf("等待商户回调超时；bad=%v", bad)
		return nil
	}
}

func httpGetBody(t *testing.T, target string) (int, string, http.Header) {
	t.Helper()
	resp, err := http.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), resp.Header
}
