package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type mapiResp struct {
	Code       int    `json:"code"`
	Msg        string `json:"msg"`
	TradeNo    string `json:"trade_no"`
	OutTradeNo string `json:"out_trade_no"`
	PayURL     string `json:"payurl"`
	QRCode     string `json:"qrcode"`
	Money      string `json:"money"`
	Mode       string `json:"mode"`
}

func callMapi(t *testing.T, gwURL string, params map[string]string, secret string) mapiResp {
	t.Helper()
	q := signedEpayParams(params, secret)
	status, body, _ := httpGetBody(t, gwURL+"/mapi.php?"+q.Encode())
	if status != http.StatusOK {
		t.Fatalf("mapi HTTP %d: %s", status, body)
	}
	var resp mapiResp
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode mapi response %q: %v", body, err)
	}
	return resp
}

func baseMapiParams(outTradeNo, payType, name, money, notifyURL string) map[string]string {
	return map[string]string{
		"pid": testMerchantPID, "type": payType, "out_trade_no": outTradeNo,
		"name": name, "money": money, "notify_url": notifyURL,
		"return_url": "https://merchant.example/return", "clientip": "203.0.113.9",
	}
}

func TestEpayUpstreamEndToEnd(t *testing.T) {
	app, store, ctx, _ := newTestApp(t, nil)
	app.notifier.Start(ctx)
	upstream := newMockUpstream(t, "2000", "upstream-secret-key")
	saveTestChannel(t, store, Channel{
		ID: "ch_up", Name: "上游一", Kind: KindEpay, Enabled: true, Priority: 10, PayTypes: "wxpay,alipay",
		Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "2000", Key: "upstream-secret-key"},
	})
	saveTestRule(t, store, NameRule{
		Label: "TUC 映射", Source: "TUC1", MatchType: "contains", Target: "AI 服务费 ¥{money}",
		Scope: "all", Priority: 10, Enabled: true,
	})
	merchantNotify := newMockMerchantNotify(t, testMerchantSecret)
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)

	params := baseMapiParams("ORDER-001", "wxpay", "TUC1", "12.34", merchantNotify.notifyURL())
	resp := callMapi(t, gw.URL, params, testMerchantSecret)
	if resp.Code != 1 || resp.Msg != "success" {
		t.Fatalf("mapi failed: %+v", resp)
	}
	if resp.TradeNo == "" || resp.OutTradeNo != "ORDER-001" || resp.Money != "12.34" {
		t.Fatalf("unexpected mapi response: %+v", resp)
	}
	if resp.QRCode != "" || resp.Mode != ModeRedirect {
		t.Fatalf("upstream payurl should be used instead of QR: %+v", resp)
	}
	if resp.PayURL != gw.URL+"/pay/"+resp.TradeNo {
		t.Fatalf("payurl = %q", resp.PayURL)
	}

	up := upstream.lastParams()
	if up["out_trade_no"] != resp.TradeNo || up["type"] != "wxpay" || up["money"] != "12.34" {
		t.Fatalf("unexpected upstream params: %#v", up)
	}
	if up["name"] != "AI 服务费 ¥12.34" {
		t.Fatalf("mapped name sent upstream = %q", up["name"])
	}
	if up["notify_url"] != gw.URL+"/notify/epay/ch_up" || up["return_url"] != gw.URL+"/return/epay/ch_up" {
		t.Fatalf("callback urls = %q / %q", up["notify_url"], up["return_url"])
	}
	if up["clientip"] != "203.0.113.9" || up["sign_type"] != "MD5" || !EpayVerify(up, "upstream-secret-key") {
		t.Fatalf("upstream signature/ip invalid: %#v", up)
	}

	order, err := store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if err != nil {
		t.Fatalf("GetOrderByTradeNo: %v", err)
	}
	if order.Status != StatusPending || order.ChannelID != "ch_up" || order.ChannelName != "上游一" {
		t.Fatalf("unexpected order after dispatch: %+v", order)
	}
	wantUpstreamPayURL := upstream.server.URL + "/cashier/UP000001"
	if order.ChannelNameUsed != "AI 服务费 ¥12.34" || order.Mode != ModeRedirect || order.UpstreamTradeNo != "UP000001" ||
		order.PayURL != wantUpstreamPayURL || order.CodeURL != upstream.qr {
		t.Fatalf("unexpected order dispatch fields: %+v", order)
	}
	if order.Name != "TUC1" || order.AmountFen != 1234 || order.NotifyURL != merchantNotify.notifyURL() {
		t.Fatalf("original order fields changed: %+v", order)
	}

	// 收银台页面
	status, html, _ := httpGetBody(t, resp.PayURL)
	if status != http.StatusOK {
		t.Fatalf("cashier HTTP %d", status)
	}
	for _, want := range []string{wantUpstreamPayURL, "AI 服务费 ¥12.34", "12.34", resp.TradeNo, "安全收银台", `"auto_redirect":true`, `"mode":"redirect"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("cashier page missing %q", want)
		}
	}
	if strings.Contains(html, "data:image/png;base64,") {
		t.Fatal("cashier should redirect to upstream page instead of rendering its QR code")
	}
	// 状态轮询：待支付
	_, stBody, _ := httpGetBody(t, gw.URL+"/pay/"+resp.TradeNo+"/status")
	var payStatus struct {
		OK     bool   `json:"ok"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(stBody), &payStatus); err != nil || payStatus.OK || payStatus.Status != StatusPending {
		t.Fatalf("unexpected pending status: %s err=%v", stBody, err)
	}

	// 上游异步通知
	cb := map[string]string{
		"pid": "2000", "trade_no": "UP000001", "out_trade_no": resp.TradeNo, "type": "wxpay",
		"name": "AI 服务费 ¥12.34", "money": "12.34", "trade_status": "TRADE_SUCCESS",
	}
	cbq := signedEpayParams(cb, "upstream-secret-key")
	cbStatus, cbBody, _ := httpGetBody(t, gw.URL+"/notify/epay/ch_up?"+cbq.Encode())
	if cbStatus != http.StatusOK || strings.TrimSpace(cbBody) != "success" {
		t.Fatalf("upstream notify: HTTP %d body=%q", cbStatus, cbBody)
	}

	// 商户应收到签名正确的异步通知
	notified := merchantNotify.wait(t)
	notifiedMap := map[string]string{}
	for k := range notified {
		notifiedMap[k] = notified.Get(k)
	}
	if !EpayVerify(notifiedMap, testMerchantSecret) {
		t.Fatal("merchant notify signature invalid")
	}
	if notified.Get("pid") != testMerchantPID || notified.Get("trade_no") != resp.TradeNo ||
		notified.Get("out_trade_no") != "ORDER-001" || notified.Get("type") != "wxpay" ||
		notified.Get("name") != "TUC1" || notified.Get("money") != "12.34" ||
		notified.Get("trade_status") != "TRADE_SUCCESS" || notified.Get("sign_type") != "MD5" {
		t.Fatalf("unexpected merchant notify: %v", notified)
	}

	waitFor(t, 3*time.Second, func() bool {
		cur, gerr := store.GetOrderByTradeNo(ctx, resp.TradeNo)
		return gerr == nil && cur.NotifyOK && cur.NotifyTries == 1
	}, "商户回调成功并写回订单")
	order, _ = store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if order.Status != StatusPaid || order.PaidBy != "epay" || !order.NotifyOK || order.NotifyTries != 1 {
		t.Fatalf("unexpected paid order: %+v", order)
	}
	if order.UpstreamTradeNo != "UP000001" || order.PaidAt == 0 || order.Late {
		t.Fatalf("unexpected paid metadata: %+v", order)
	}

	// 支付后状态接口返回签名后的 return_url
	_, stBody, _ = httpGetBody(t, gw.URL+"/pay/"+resp.TradeNo+"/status")
	var paidStatus struct {
		OK        bool   `json:"ok"`
		Status    string `json:"status"`
		ReturnURL string `json:"return_url"`
	}
	if err := json.Unmarshal([]byte(stBody), &paidStatus); err != nil || !paidStatus.OK || paidStatus.Status != StatusPaid {
		t.Fatalf("unexpected paid status: %s err=%v", stBody, err)
	}
	ru, err := url.Parse(paidStatus.ReturnURL)
	if err != nil || !strings.HasPrefix(paidStatus.ReturnURL, "https://merchant.example/return?") {
		t.Fatalf("signed return_url = %q err=%v", paidStatus.ReturnURL, err)
	}
	ruParams := map[string]string{}
	for k := range ru.Query() {
		ruParams[k] = ru.Query().Get(k)
	}
	if !EpayVerify(ruParams, testMerchantSecret) || ruParams["trade_no"] != resp.TradeNo || ruParams["trade_status"] != "TRADE_SUCCESS" {
		t.Fatalf("return_url signature invalid: %v", ru.Query())
	}

	// 查单接口（key 方式）
	apiQuery := url.Values{}
	apiQuery.Set("act", "order")
	apiQuery.Set("pid", testMerchantPID)
	apiQuery.Set("key", testMerchantSecret)
	apiQuery.Set("out_trade_no", "ORDER-001")
	_, apiBody, _ := httpGetBody(t, gw.URL+"/api.php?"+apiQuery.Encode())
	var apiResp struct {
		Code       int    `json:"code"`
		Msg        string `json:"msg"`
		TradeNo    string `json:"trade_no"`
		OutTradeNo string `json:"out_trade_no"`
		Type       string `json:"type"`
		Name       string `json:"name"`
		Money      string `json:"money"`
		Status     int    `json:"status"`
		EndTime    string `json:"endtime"`
	}
	if err := json.Unmarshal([]byte(apiBody), &apiResp); err != nil {
		t.Fatalf("decode api.php response: %v body=%s", err, apiBody)
	}
	if apiResp.Code != 1 || apiResp.Status != 1 || apiResp.TradeNo != resp.TradeNo ||
		apiResp.OutTradeNo != "ORDER-001" || apiResp.Money != "12.34" || apiResp.Name != "TUC1" ||
		apiResp.Type != "wxpay" || apiResp.EndTime == "" {
		t.Fatalf("unexpected api.php response: %+v", apiResp)
	}

	// 重复下单：已支付的商户单号应被拒绝；上游不再被调用。
	dup := callMapi(t, gw.URL, params, testMerchantSecret)
	if dup.Code != -1 || !strings.Contains(dup.Msg, "已支付") {
		t.Fatalf("duplicate paid order should be rejected: %+v", dup)
	}
	if upstream.callCount() != 1 {
		t.Fatalf("upstream mapi calls = %d, want 1", upstream.callCount())
	}

	// 重复回调保持幂等：不重复触发商户通知。
	cbStatus, cbBody, _ = httpGetBody(t, gw.URL+"/notify/epay/ch_up?"+cbq.Encode())
	if cbStatus != http.StatusOK || strings.TrimSpace(cbBody) != "success" {
		t.Fatalf("duplicate notify: HTTP %d body=%q", cbStatus, cbBody)
	}
	select {
	case extra := <-merchantNotify.ch:
		t.Fatalf("duplicate callback triggered extra merchant notify: %v", extra)
	case <-time.After(150 * time.Millisecond):
	}
	order, _ = store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if order.NotifyTries != 1 {
		t.Fatalf("notify tries after duplicate callback = %d, want 1", order.NotifyTries)
	}
}

func TestUpstreamFailoverIdempotencyAndLatePayment(t *testing.T) {
	app, store, ctx, _ := newTestApp(t, nil)
	app.notifier.Start(ctx)

	failUp := newMockUpstream(t, "3001", "fail-secret-key")
	failUp.setFail(true)
	okUp := newMockUpstream(t, "3002", "ok-secret-key")
	saveTestChannel(t, store, Channel{
		ID: "ch_fail", Name: "失败通道", Kind: KindEpay, Enabled: true, Priority: 1, PayTypes: "wxpay,alipay",
		Config: ChannelConfig{GatewayURL: failUp.server.URL, PID: "3001", Key: "fail-secret-key"},
	})
	saveTestChannel(t, store, Channel{
		ID: "ch_ok", Name: "成功通道", Kind: KindEpay, Enabled: true, Priority: 2, PayTypes: "wxpay,alipay",
		Config: ChannelConfig{GatewayURL: okUp.server.URL, PID: "3002", Key: "ok-secret-key"},
	})
	saveTestRule(t, store, NameRule{
		Label: "仅成功通道改名", Source: "*", MatchType: "contains", Target: "指定通道-{name}",
		Scope: "channel:ch_ok", Priority: 1, Enabled: true,
	})
	merchantNotify := newMockMerchantNotify(t, testMerchantSecret)
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)

	params := baseMapiParams("ORDER-FB", "alipay", "原始商品", "5.00", merchantNotify.notifyURL())

	// 错误签名
	bad := signedEpayParams(params, "wrong-secret")
	_, badBody, _ := httpGetBody(t, gw.URL+"/mapi.php?"+bad.Encode())
	var badResp mapiResp
	_ = json.Unmarshal([]byte(badBody), &badResp)
	if badResp.Code != -1 || !strings.Contains(badResp.Msg, "签名") || failUp.callCount() != 0 {
		t.Fatalf("invalid sign should be rejected before dispatch: %+v", badResp)
	}

	resp := callMapi(t, gw.URL, params, testMerchantSecret)
	if resp.Code != 1 {
		t.Fatalf("failover mapi failed: %+v", resp)
	}
	if failUp.callCount() != 1 || okUp.callCount() != 1 {
		t.Fatalf("expected both channels tried once, got fail=%d ok=%d", failUp.callCount(), okUp.callCount())
	}
	if got := okUp.lastParams()["name"]; got != "指定通道-原始商品" {
		t.Fatalf("channel-specific mapped name = %q", got)
	}
	order, err := store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if err != nil {
		t.Fatalf("GetOrder: %v", err)
	}
	if order.ChannelID != "ch_ok" || order.ChannelName != "成功通道" || order.ChannelNameUsed != "指定通道-原始商品" {
		t.Fatalf("unexpected failover order: %+v", order)
	}
	events, _ := store.ListOrderEvents(ctx, resp.TradeNo, 50)
	var sawFailed, sawSuccess bool
	for _, ev := range events {
		if ev.Kind == "dispatch_failed" {
			sawFailed = true
		}
		if ev.Kind == "dispatch_success" {
			sawSuccess = true
		}
	}
	if !sawFailed || !sawSuccess {
		t.Fatalf("timeline missing failover events: %+v", events)
	}

	// 参数相同的重复下单：幂等返回同一订单，不重复调用上游。
	same := callMapi(t, gw.URL, params, testMerchantSecret)
	if same.Code != 1 || same.TradeNo != resp.TradeNo || same.PayURL != resp.PayURL {
		t.Fatalf("idempotent retry mismatch: %+v vs %+v", same, resp)
	}
	if failUp.callCount() != 1 || okUp.callCount() != 1 {
		t.Fatalf("idempotent retry should not call upstream again: fail=%d ok=%d", failUp.callCount(), okUp.callCount())
	}
	// 金额不一致：拒绝。
	changedParams := baseMapiParams("ORDER-FB", "alipay", "原始商品", "6.00", merchantNotify.notifyURL())
	conflict := callMapi(t, gw.URL, changedParams, testMerchantSecret)
	if conflict.Code != -1 || !strings.Contains(conflict.Msg, "不一致") {
		t.Fatalf("conflicting pending order should be rejected: %+v", conflict)
	}

	// 错误签名的上游回调
	cb := map[string]string{
		"pid": "3002", "trade_no": "UP-LATE", "out_trade_no": resp.TradeNo, "type": "alipay",
		"name": "指定通道-原始商品", "money": "5.00", "trade_status": "TRADE_SUCCESS",
	}
	badCB := signedEpayParams(cb, "wrong-upstream-key")
	cbStatus, _, _ := httpGetBody(t, gw.URL+"/notify/epay/ch_ok?"+badCB.Encode())
	if cbStatus != http.StatusBadRequest {
		t.Fatalf("bad-sign callback status = %d, want 400", cbStatus)
	}
	order, _ = store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if order.Status != StatusPending {
		t.Fatalf("bad-sign callback changed order status: %+v", order)
	}

	// 签名正确但金额不一致
	wrongMoney := map[string]string{
		"pid": "3002", "trade_no": "UP-LATE", "out_trade_no": resp.TradeNo, "type": "alipay",
		"name": "指定通道-原始商品", "money": "9.99", "trade_status": "TRADE_SUCCESS",
	}
	wmQ := signedEpayParams(wrongMoney, "ok-secret-key")
	wmStatus, wmBody, _ := httpGetBody(t, gw.URL+"/notify/epay/ch_ok?"+wmQ.Encode())
	if wmStatus != http.StatusOK || strings.TrimSpace(wmBody) != "success" {
		t.Fatalf("mismatch callback should be acknowledged without credit: HTTP %d body=%q", wmStatus, wmBody)
	}
	order, _ = store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if order.Status != StatusPending {
		t.Fatalf("amount-mismatch callback must not mark paid: %+v", order)
	}
	select {
	case extra := <-merchantNotify.ch:
		t.Fatalf("mismatch callback should not notify merchant: %v", extra)
	default:
	}

	// 让订单过期并关单
	past := time.Now().Add(-time.Minute).Unix()
	if _, err := store.db.ExecContext(ctx, `UPDATE orders SET expire_at=? WHERE trade_no=?`, past, resp.TradeNo); err != nil {
		t.Fatalf("force expire: %v", err)
	}
	closed, err := app.ExpireOrders(ctx, time.Now().Unix())
	if err != nil || closed != 1 {
		t.Fatalf("ExpireOrders = %d, err=%v", closed, err)
	}
	order, _ = store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if order.Status != StatusClosed {
		t.Fatalf("expired order should be closed: %+v", order)
	}

	// 超时关闭后渠道仍回调支付成功：应标记超时补付并正常通知商户。
	goodQ := signedEpayParams(cb, "ok-secret-key")
	cbStatus, cbBody, _ := httpGetBody(t, gw.URL+"/notify/epay/ch_ok?"+goodQ.Encode())
	if cbStatus != http.StatusOK || strings.TrimSpace(cbBody) != "success" {
		t.Fatalf("late callback: HTTP %d body=%q", cbStatus, cbBody)
	}
	lateNotify := merchantNotify.wait(t)
	if lateNotify.Get("trade_no") != resp.TradeNo || lateNotify.Get("trade_status") != "TRADE_SUCCESS" {
		t.Fatalf("unexpected late merchant notify: %v", lateNotify)
	}
	waitFor(t, 3*time.Second, func() bool {
		cur, gerr := store.GetOrderByTradeNo(ctx, resp.TradeNo)
		return gerr == nil && cur.NotifyOK && cur.NotifyTries == 1
	}, "超时补付的商户回调成功并写回订单")
	order, _ = store.GetOrderByTradeNo(ctx, resp.TradeNo)
	if order.Status != StatusPaid || !order.Late || order.PaidBy != "epay" || !order.NotifyOK {
		t.Fatalf("late payment order metadata: %+v", order)
	}
	if order.StatusText() != "超时补付" {
		t.Fatalf("late status text = %q", order.StatusText())
	}
}

func TestSubmitRedirectAndProviderReturn(t *testing.T) {
	app, store, ctx, _ := newTestApp(t, nil)
	app.notifier.Start(ctx)
	upstream := newMockUpstream(t, "4001", "submit-secret")
	saveTestChannel(t, store, Channel{
		ID: "ch_submit", Name: "提交测试通道", Kind: KindEpay, Enabled: true, Priority: 10, PayTypes: "wxpay",
		Config: ChannelConfig{GatewayURL: upstream.server.URL, PID: "4001", Key: "submit-secret"},
	})
	upstream.setQRPay("", "https://upstream.example/cashier/abc")
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(gw.Close)
	merchantNotify := newMockMerchantNotify(t, testMerchantSecret)
	params := baseMapiParams("ORDER-SUBMIT", "wxpay", "测试商品", "2.50", merchantNotify.notifyURL())
	q := signedEpayParams(params, testMerchantSecret)

	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(gw.URL + "/submit.php?" + q.Encode())
	if err != nil {
		t.Fatalf("GET submit: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("submit status = %d, want 302", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, gw.URL+"/pay/") {
		t.Fatalf("submit redirect location = %q", loc)
	}
	tradeNo := strings.TrimPrefix(loc, gw.URL+"/pay/")
	order, err := store.GetOrderByTradeNo(ctx, tradeNo)
	if err != nil {
		t.Fatalf("order from submit not found: %v", err)
	}
	if order.Source != "submit" || order.Status != StatusPending || order.Mode != "" {
		t.Fatalf("submit should create order only and defer dispatch to cashier: %+v", order)
	}
	// 打开收银台时才按付款人浏览器场景派单；Go 客户端默认按电脑场景处理。
	_, html, _ := httpGetBody(t, loc)
	if !strings.Contains(html, "前往支付 ¥2.50") || !strings.Contains(html, "https://upstream.example/cashier/abc") {
		t.Fatalf("redirect cashier page missing pay link")
	}
	order, err = store.GetOrderByTradeNo(ctx, tradeNo)
	if err != nil {
		t.Fatalf("order after cashier dispatch not found: %v", err)
	}
	if order.Mode != ModeRedirect || order.PayScene != ScenePC {
		t.Fatalf("cashier should dispatch submit order in pc scene: %+v", order)
	}
	if order.PayURL != "https://upstream.example/cashier/abc" || order.CodeURL != "" {
		t.Fatalf("unexpected redirect order urls: %+v", order)
	}
	// 上游同步返回：携带 out_trade_no 跳回收银台（未验签前不改变订单状态）。
	retResp, err := client.Get(gw.URL + "/return/epay/ch_submit?out_trade_no=" + url.QueryEscape(tradeNo))
	if err != nil {
		t.Fatalf("GET return: %v", err)
	}
	_ = retResp.Body.Close()
	if retResp.StatusCode != http.StatusFound || retResp.Header.Get("Location") != gw.URL+"/pay/"+tradeNo {
		t.Fatalf("provider return should redirect to cashier: %d %q", retResp.StatusCode, retResp.Header.Get("Location"))
	}
	order, _ = store.GetOrderByTradeNo(ctx, tradeNo)
	if order.Status != StatusPending {
		t.Fatalf("sync return must not change order state without callback: %+v", order)
	}
}
