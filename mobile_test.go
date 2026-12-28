package main

import (
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

const (
	uaMobileSafari = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
	uaWeChat       = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 MicroMessenger/8.0.49(0x1800312c) NetType/WIFI Language/zh_CN"
	uaAlipay       = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 AlipayClient/10.5.86.8000"
)

func mobileTestClient(noRedirect bool) *http.Client {
	if noRedirect {
		return &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	return &http.Client{}
}

func doUARequest(t *testing.T, client *http.Client, target, ua string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func submitMobileOrder(t *testing.T, client *http.Client, gwURL, payType, outTradeNo, ua string) (string, string) {
	t.Helper()
	params := baseMapiParams(outTradeNo, payType, "手机端测试商品", "1.23", "https://merchant.example/notify")
	params["device"] = "pc" // 模拟 New API 始终传 pc，验证由收银台浏览器 UA 决定场景。
	q := signedEpayParams(params, testMerchantSecret)
	resp, _ := doUARequest(t, client, gwURL+"/submit.php?"+q.Encode(), ua)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("submit status = %d, want 302", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, gwURL+"/pay/") {
		t.Fatalf("submit location = %q", loc)
	}
	tradeNo := strings.TrimPrefix(loc, gwURL+"/pay/")
	return loc, tradeNo
}

func TestSubmitLazyDispatchByMobileUserAgent(t *testing.T) {
	t.Run("wechat_h5", func(t *testing.T) {
		app, store, _, _ := newTestApp(t, nil)
		merchantPriv, merchantPubPEM := generateTestRSA(t)
		_, platformPubPEM := generateTestRSA(t)
		mock := newWechatMock(t, mustParsePublic(t, merchantPubPEM))
		cfg := wechatTestChannelConfig(t, mock.server.URL, merchantPriv, platformPubPEM)
		saveTestChannel(t, store, Channel{
			ID: "ch_wx_mobile", Name: "微信直连", Kind: KindWechat, Enabled: true, Priority: 10,
			PayTypes: "wxpay", Config: cfg,
		})
		gw := httptest.NewServer(app.Handler())
		t.Cleanup(gw.Close)
		client := mobileTestClient(true)
		loc, tradeNo := submitMobileOrder(t, client, gw.URL, "wxpay", "MOBILE-WX-H5-1", uaMobileSafari)

		order, err := store.GetOrderByTradeNo(context.Background(), tradeNo)
		if err != nil {
			t.Fatalf("load order: %v", err)
		}
		if order.Mode != "" || order.PayScene != "" {
			t.Fatalf("submit should not dispatch yet: %+v", order)
		}

		resp, html := doUARequest(t, client, loc, uaMobileSafari)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("cashier status = %d", resp.StatusCode)
		}
		if !strings.Contains(html, "正在前往微信支付") || !strings.Contains(html, "打开微信支付") ||
			!strings.Contains(html, "https://wx.tenpay.com/cgi-bin/mmpayweb-bin/checkmweb") {
			t.Fatalf("cashier page missing wechat h5 redirect content")
		}
		if !strings.Contains(html, `"auto_redirect":true`) || !strings.Contains(html, `"mode":"h5"`) {
			t.Fatalf("cashier page missing auto redirect flags")
		}
		order, _ = store.GetOrderByTradeNo(context.Background(), tradeNo)
		if order.Mode != ModeH5 || order.PayScene != SceneMobile || order.PayURL == "" {
			t.Fatalf("unexpected dispatched h5 order: %+v", order)
		}
		h5u, err := url.Parse(order.PayURL)
		if err != nil || h5u.Query().Get("prepay_id") != "H5PREPAY" ||
			h5u.Query().Get("redirect_url") != gw.URL+"/pay/"+tradeNo {
			t.Fatalf("unexpected h5_url: %q err=%v", order.PayURL, err)
		}
		mock.mu.Lock()
		h5req := mock.h5
		mock.mu.Unlock()
		if h5req.OutTradeNo != tradeNo || h5req.SceneInfo.PayerClientIP != "203.0.113.9" {
			t.Fatalf("unexpected h5 request: %+v", h5req)
		}
	})

	t.Run("alipay_wap", func(t *testing.T) {
		app, store, _, _ := newTestApp(t, nil)
		appPriv, appPub := generateTestRSA(t)
		aliPriv, aliPub := generateTestRSA(t)
		mock := newAlipayMock(t, mustParsePublic(t, appPub), mustParsePrivate(t, aliPriv))
		cfg := alipayTestConfig(t, mock.server.URL, appPriv, aliPub)
		saveTestChannel(t, store, Channel{
			ID: "ch_ali_mobile", Name: "支付宝直连", Kind: KindAlipay, Enabled: true, Priority: 10,
			PayTypes: "alipay", Config: cfg,
		})
		gw := httptest.NewServer(app.Handler())
		t.Cleanup(gw.Close)
		client := mobileTestClient(true)
		loc, tradeNo := submitMobileOrder(t, client, gw.URL, "alipay", "MOBILE-ALI-WAP-1", uaMobileSafari)

		resp, html := doUARequest(t, client, loc, uaMobileSafari)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("cashier status = %d", resp.StatusCode)
		}
		if !strings.Contains(html, "正在前往支付宝") || !strings.Contains(html, "打开支付宝") || !strings.Contains(html, "alipay.trade.wap.pay") {
			t.Fatalf("cashier page missing alipay wap content")
		}
		if !strings.Contains(html, `"auto_redirect":true`) || !strings.Contains(html, `"mode":"wap"`) {
			t.Fatalf("cashier page missing wap auto redirect flags")
		}
		order, _ := store.GetOrderByTradeNo(context.Background(), tradeNo)
		if order.Mode != ModeWap || order.PayScene != SceneMobile {
			t.Fatalf("unexpected alipay wap order: %+v", order)
		}
		u, err := url.Parse(order.PayURL)
		if err != nil || u.Query().Get("method") != "alipay.trade.wap.pay" {
			t.Fatalf("unexpected alipay wap url: %q err=%v", order.PayURL, err)
		}
		mock.mu.Lock()
		precreates := mock.precreates
		mock.mu.Unlock()
		if precreates != 0 {
			t.Fatalf("mobile alipay should not call precreate, got %d", precreates)
		}
	})
}

func TestWechatInAppOAuthJSAPIEndToEnd(t *testing.T) {
	app, store, _, _ := newTestApp(t, nil)
	merchantPriv, merchantPubPEM := generateTestRSA(t)
	_, platformPubPEM := generateTestRSA(t)
	mock := newWechatMock(t, mustParsePublic(t, merchantPubPEM))
	mock.mpSecret = "mp-test-secret"
	mock.oauthOpenID = "o_openid_e2e"
	cfg := wechatTestChannelConfig(t, mock.server.URL, merchantPriv, platformPubPEM)
	cfg.MPSecret = mock.mpSecret
	cfg.MPAPIBase = mock.server.URL
	cfg.MPOAuthURL = mock.server.URL + "/connect/oauth2/authorize"
	saveTestChannel(t, store, Channel{
		ID: "ch_wx_oauth", Name: "微信 JSAPI", Kind: KindWechat, Enabled: true, Priority: 10,
		PayTypes: "wxpay", Config: cfg,
	})
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)
	client := mobileTestClient(true)
	loc, tradeNo := submitMobileOrder(t, client, gw.URL, "wxpay", "WX-INAPP-1", uaWeChat)

	// 1) 微信内打开收银台：未取得 openid 且配置了公众号渠道 -> 重定向至 OAuth 授权页。
	resp, _ := doUARequest(t, client, loc, uaWeChat)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("first cashier status = %d, want OAuth 302", resp.StatusCode)
	}
	authLoc := resp.Header.Get("Location")
	if !strings.HasPrefix(authLoc, mock.server.URL+"/connect/oauth2/authorize?") || !strings.HasSuffix(authLoc, "#wechat_redirect") {
		t.Fatalf("unexpected OAuth authorize url: %s", authLoc)
	}
	authU, err := url.Parse(authLoc)
	if err != nil {
		t.Fatalf("parse OAuth url: %v", err)
	}
	aq := authU.Query()
	if aq.Get("appid") != "wx_app_123" || aq.Get("scope") != "snsapi_base" || aq.Get("state") != tradeNo+".ch_wx_oauth" {
		t.Fatalf("unexpected OAuth query: %v", aq)
	}
	if aq.Get("redirect_uri") != gw.URL+"/pay/"+tradeNo+"/wx-oauth" {
		t.Fatalf("redirect_uri = %q", aq.Get("redirect_uri"))
	}
	order, _ := store.GetOrderByTradeNo(context.Background(), tradeNo)
	if order.OpenID != "" || order.Mode != "" {
		t.Fatalf("order should not be dispatched before OAuth callback: %+v", order)
	}

	// 2) 模拟微信授权回调：用 code 换 openid 并跳回收银台。
	callbackURL := aq.Get("redirect_uri") + "?code=CODE-E2E&state=" + url.QueryEscape(aq.Get("state"))
	resp, _ = doUARequest(t, client, callbackURL, uaWeChat)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("oauth callback status = %d, want 302", resp.StatusCode)
	}
	if resp.Header.Get("Location") != gw.URL+"/pay/"+tradeNo+"?oauth=1" {
		t.Fatalf("oauth callback redirect = %q", resp.Header.Get("Location"))
	}
	order, _ = store.GetOrderByTradeNo(context.Background(), tradeNo)
	if order.OpenID != "o_openid_e2e" || order.Mode != "" {
		t.Fatalf("openid not saved or dispatched too early: %+v", order)
	}

	// 3) 回到收银台：按 openid 创建 JSAPI 订单并渲染自动调起参数。
	resp, html := doUARequest(t, client, gw.URL+"/pay/"+tradeNo+"?oauth=1", uaWeChat)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cashier after oauth status = %d", resp.StatusCode)
	}
	if !strings.Contains(html, "正在调起微信支付") || !strings.Contains(html, "jsapiPayBtn") ||
		!strings.Contains(html, "prepay_id=wx20260101prepay") || !strings.Contains(html, `"auto_jsapi":true`) {
		t.Fatalf("cashier page missing JSAPI content")
	}
	order, _ = store.GetOrderByTradeNo(context.Background(), tradeNo)
	if order.Mode != ModeJSAPI || order.PrepayID != "wx20260101prepay" || order.OpenID != "o_openid_e2e" ||
		order.PayScene != SceneWeChat || order.ChannelID != "ch_wx_oauth" {
		t.Fatalf("unexpected jsapi order: %+v", order)
	}
	mock.mu.Lock()
	jsreq := mock.jsapi
	oauthCalls := mock.oauthCalls
	mock.mu.Unlock()
	if jsreq.OutTradeNo != tradeNo || jsreq.Payer.OpenID != "o_openid_e2e" || oauthCalls != 1 {
		t.Fatalf("unexpected jsapi/oauth calls: js=%+v oauthCalls=%d", jsreq, oauthCalls)
	}

	// 4) 再次刷新收银台不会重复派单或重复授权。
	resp, html = doUARequest(t, client, gw.URL+"/pay/"+tradeNo, uaWeChat)
	if resp.StatusCode != http.StatusOK || !strings.Contains(html, "jsapiPayBtn") {
		t.Fatalf("refresh cashier should keep jsapi page, status=%d", resp.StatusCode)
	}
	mock.mu.Lock()
	oauthCallsAfter := mock.oauthCalls
	mock.mu.Unlock()
	if oauthCallsAfter != 1 {
		t.Fatalf("refresh triggered extra OAuth calls: %d", oauthCallsAfter)
	}
}

func TestCashierWechatFallbackAndAlipayHint(t *testing.T) {
	t.Run("wechat_long_press_qr", func(t *testing.T) {
		app, store, _, _ := newTestApp(t, nil)
		merchantPriv, merchantPubPEM := generateTestRSA(t)
		_, platformPubPEM := generateTestRSA(t)
		mock := newWechatMock(t, mustParsePublic(t, merchantPubPEM))
		cfg := wechatTestChannelConfig(t, mock.server.URL, merchantPriv, platformPubPEM)
		saveTestChannel(t, store, Channel{
			ID: "ch_wx_qr", Name: "微信扫码", Kind: KindWechat, Enabled: true, Priority: 10,
			PayTypes: "wxpay", Config: cfg,
		})
		gw := httptest.NewServer(app.Handler())
		t.Cleanup(gw.Close)
		client := mobileTestClient(true)
		loc, tradeNo := submitMobileOrder(t, client, gw.URL, "wxpay", "WX-INAPP-QR-1", uaWeChat)
		resp, html := doUARequest(t, client, loc, uaWeChat)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("cashier status = %d, want 200 (no OAuth without MPSecret)", resp.StatusCode)
		}
		if !strings.Contains(html, "请长按识别二维码") || !strings.Contains(html, "data:image/png;base64,") {
			t.Fatalf("wechat fallback page missing long-press QR hint")
		}
		order, _ := store.GetOrderByTradeNo(context.Background(), tradeNo)
		if order.Mode != ModeQRCode || order.PayScene != SceneWeChat {
			t.Fatalf("unexpected fallback order: %+v", order)
		}
		mock.mu.Lock()
		jsCalls := mock.jsapi.OutTradeNo
		mock.mu.Unlock()
		if jsCalls != "" {
			t.Fatalf("JSAPI should not be called without MPSecret, got %q", jsCalls)
		}
	})

	t.Run("alipay_inside_wechat_hint", func(t *testing.T) {
		app, store, _, _ := newTestApp(t, nil)
		// 同时存在可做 JSAPI 的微信渠道，确认支付宝订单不会误触发微信 OAuth。
		saveTestChannel(t, store, Channel{
			ID: "ch_wx_dummy", Name: "微信干扰项", Kind: KindWechat, Enabled: true, Priority: 1,
			PayTypes: "wxpay", Config: ChannelConfig{AppID: "wx_app_dummy", MPSecret: "dummy-mp-secret"},
		})
		appPriv, appPub := generateTestRSA(t)
		aliPriv, aliPub := generateTestRSA(t)
		mock := newAlipayMock(t, mustParsePublic(t, appPub), mustParsePrivate(t, aliPriv))
		cfg := alipayTestConfig(t, mock.server.URL, appPriv, aliPub)
		saveTestChannel(t, store, Channel{
			ID: "ch_ali_wx", Name: "支付宝直连", Kind: KindAlipay, Enabled: true, Priority: 10,
			PayTypes: "alipay", Config: cfg,
		})
		gw := httptest.NewServer(app.Handler())
		t.Cleanup(gw.Close)
		client := mobileTestClient(true)
		loc, tradeNo := submitMobileOrder(t, client, gw.URL, "alipay", "ALI-INSIDE-WX-1", uaWeChat)
		resp, html := doUARequest(t, client, loc, uaWeChat)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("cashier status = %d", resp.StatusCode)
		}
		if !strings.Contains(html, "微信内无法直接拉起支付宝") || !strings.Contains(html, "copyLinkBtn") {
			t.Fatalf("cashier page missing wechat-alipay hint")
		}
		if !strings.Contains(html, `"auto_redirect":false`) || strings.Contains(html, `"auto_redirect":true`) {
			t.Fatalf("alipay wap inside wechat must not auto redirect")
		}
		order, _ := store.GetOrderByTradeNo(context.Background(), tradeNo)
		if order.Mode != ModeWap || order.PayScene != SceneWeChat {
			t.Fatalf("unexpected alipay order in wechat: %+v", order)
		}
	})
}

func TestSceneDetectionAndSQLiteColumnMigration(t *testing.T) {
	cases := []struct {
		ua   string
		want string
	}{
		{uaMobileSafari, SceneMobile},
		{uaWeChat, SceneWeChat},
		{uaAlipay, SceneAlipay},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0", ScenePC},
		{"Go-http-client/1.1", ScenePC},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/pay/x", nil)
		req.Header.Set("User-Agent", tc.ua)
		if got := DetectSceneFromRequest(req); got != tc.want {
			t.Fatalf("UA %q scene = %q, want %q", tc.ua, got, tc.want)
		}
	}
	if NormalizeScene("mobile") != SceneMobile || NormalizeScene("WeChat") != SceneWeChat ||
		NormalizeScene("alipayclient") != SceneAlipay || NormalizeScene("pc") != ScenePC || NormalizeScene("unknown") != "" {
		t.Fatal("NormalizeScene mapping mismatch")
	}
	desktopReq := httptest.NewRequest(http.MethodGet, "/mapi.php", nil)
	desktopReq.Header.Set("User-Agent", "Go-http-client/1.1")
	if got := SceneForMapi("mobile", desktopReq); got != SceneMobile {
		t.Fatalf("SceneForMapi device mobile = %q", got)
	}
	if got := SceneForMapi("", desktopReq); got != ScenePC {
		t.Fatalf("SceneForMapi empty desktop = %q", got)
	}
	mobileReq := httptest.NewRequest(http.MethodGet, "/mapi.php", nil)
	mobileReq.Header.Set("User-Agent", uaMobileSafari)
	if got := SceneForMapi("", mobileReq); got != SceneMobile {
		t.Fatalf("SceneForMapi empty mobile UA = %q", got)
	}
	if upstreamDevice(SceneWeChat) != "mobile" || upstreamDevice(ScenePC) != "pc" {
		t.Fatal("upstreamDevice mapping mismatch")
	}
	for mode, want := range map[string]bool{
		ModePage: true, ModeRedirect: true, ModeH5: true, ModeWap: true,
		ModeQRCode: false, ModeImage: false, ModeJSAPI: false, "": false,
	} {
		if got := modeAutoRedirects(mode); got != want {
			t.Fatalf("modeAutoRedirects(%q) = %v, want %v", mode, got, want)
		}
	}

	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE orders(trade_no TEXT PRIMARY KEY)`); err != nil {
		t.Fatalf("create legacy orders: %v", err)
	}
	for _, n := range []int{1, 2} {
		for _, col := range []struct{ name, ddl string }{
			{"pay_scene", "pay_scene TEXT NOT NULL DEFAULT ''"},
			{"open_id", "open_id TEXT NOT NULL DEFAULT ''"},
			{"prepay_id", "prepay_id TEXT NOT NULL DEFAULT ''"},
		} {
			if err := ensureSQLiteColumn(db, "orders", col.name, col.ddl); err != nil {
				t.Fatalf("ensureSQLiteColumn pass %d %s: %v", n, col.name, err)
			}
		}
	}
	if _, err := db.Exec(`INSERT INTO orders(trade_no) VALUES('T1')`); err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}
	var payScene, openID, prepayID string
	if err := db.QueryRow(`SELECT pay_scene, open_id, prepay_id FROM orders WHERE trade_no='T1'`).Scan(&payScene, &openID, &prepayID); err != nil {
		t.Fatalf("select migrated columns: %v", err)
	}
	if payScene != "" || openID != "" || prepayID != "" {
		t.Fatalf("unexpected migrated defaults: %q %q %q", payScene, openID, prepayID)
	}
}
