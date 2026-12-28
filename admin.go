package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	adminCookieName = "epay_admin_sid"
	adminSessionTTL = 12 * time.Hour
)

type adminSession struct {
	ID        string
	Username  string
	CSRF      string
	ExpiresAt time.Time
}

type Admin struct {
	app      *App
	mu       sync.Mutex
	sessions map[string]*adminSession
}

func NewAdmin(app *App) *Admin {
	return &Admin{app: app, sessions: make(map[string]*adminSession)}
}

type ctxKey string

const adminSessionCtxKey ctxKey = "admin_session"

func sessionFrom(r *http.Request) *adminSession {
	s, _ := r.Context().Value(adminSessionCtxKey).(*adminSession)
	return s
}

func (ad *Admin) currentSession(r *http.Request) *adminSession {
	c, err := r.Cookie(adminCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	ad.mu.Lock()
	defer ad.mu.Unlock()
	s := ad.sessions[c.Value]
	if s == nil {
		return nil
	}
	if time.Now().After(s.ExpiresAt) {
		delete(ad.sessions, c.Value)
		return nil
	}
	return s
}

func (ad *Admin) createSession(w http.ResponseWriter, r *http.Request, username string) (*adminSession, error) {
	s := &adminSession{
		ID:        RandomHex(32),
		Username:  username,
		CSRF:      RandomHex(16),
		ExpiresAt: time.Now().Add(adminSessionTTL),
	}
	now := time.Now()
	ad.mu.Lock()
	for id, old := range ad.sessions {
		if now.After(old.ExpiresAt) || len(ad.sessions) > 500 {
			delete(ad.sessions, id)
		}
	}
	ad.sessions[s.ID] = s
	ad.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     adminCookieName,
		Value:    s.ID,
		Path:     ad.app.cfg.CookiePath(),
		HttpOnly: true,
		Secure:   requestIsHTTPS(r, ad.app.cfg),
		SameSite: ad.adminCookieSameSite(r),
		MaxAge:   int(adminSessionTTL / time.Second),
	})
	return s, nil
}

// adminCookieSameSite：配置了后台 iframe 白名单且当前为 HTTPS 时改用 SameSite=None，允许跨站 iframe 保持登录态。
func (ad *Admin) adminCookieSameSite(r *http.Request) http.SameSite {
	if !requestIsHTTPS(r, ad.app.cfg) {
		return http.SameSiteLaxMode
	}
	if st, err := ad.app.store.GetSettings(r.Context()); err == nil && strings.TrimSpace(st.AdminFrameAncestors) != "" {
		return http.SameSiteNoneMode
	}
	return http.SameSiteLaxMode
}

func requestIsHTTPS(r *http.Request, cfg *Config) bool {
	if r.TLS != nil {
		return true
	}
	if strings.EqualFold(firstForwardedValue(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	return strings.HasPrefix(strings.ToLower(cfg.BaseURL), "https://")
}

func (ad *Admin) clearSession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(adminCookieName); err == nil && c.Value != "" {
		ad.mu.Lock()
		delete(ad.sessions, c.Value)
		ad.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     adminCookieName,
		Value:    "",
		Path:     ad.app.cfg.CookiePath(),
		HttpOnly: true,
		Secure:   requestIsHTTPS(r, ad.app.cfg),
		SameSite: ad.adminCookieSameSite(r),
		MaxAge:   -1,
	})
}

func (ad *Admin) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := ad.currentSession(r)
		if s == nil {
			http.Redirect(w, r, ad.app.cfg.Path("/admin/login"), http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), adminSessionCtxKey, s)
		next(w, r.WithContext(ctx))
	}
}

func (ad *Admin) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := sessionFrom(r)
		if s == nil {
			http.Redirect(w, r, ad.app.cfg.Path("/admin/login"), http.StatusSeeOther)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "表单解析失败", http.StatusBadRequest)
			return
		}
		token := r.PostFormValue("csrf")
		if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) != 1 {
			http.Error(w, "CSRF 校验失败，请刷新页面后重试", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (ad *Admin) noCache(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		next(w, r)
	}
}

func (ad *Admin) Register(mux *http.ServeMux) {
	get := func(h http.HandlerFunc) http.HandlerFunc {
		return ad.requireAuth(ad.noCache(h))
	}
	post := func(h http.HandlerFunc) http.HandlerFunc {
		return ad.requireAuth(ad.requireCSRF(ad.noCache(h)))
	}
	mux.HandleFunc("GET /admin/login", ad.noCache(ad.handleLoginPage))
	mux.HandleFunc("POST /admin/login", ad.noCache(ad.handleLoginPost))
	mux.HandleFunc("GET /admin", get(ad.handleDashboard))
	mux.HandleFunc("GET /admin/{$}", get(ad.handleDashboard))
	mux.HandleFunc("POST /admin/logout", post(ad.handleLogout))

	mux.HandleFunc("GET /admin/orders", get(ad.handleOrders))
	mux.HandleFunc("GET /admin/orders/{trade}", get(ad.handleOrderDetail))
	mux.HandleFunc("POST /admin/orders/{trade}/notify", post(ad.handleOrderAction("notify")))
	mux.HandleFunc("POST /admin/orders/{trade}/paid", post(ad.handleOrderAction("paid")))
	mux.HandleFunc("POST /admin/orders/{trade}/close", post(ad.handleOrderAction("close")))
	mux.HandleFunc("POST /admin/orders/{trade}/sync", post(ad.handleOrderAction("sync")))

	mux.HandleFunc("GET /admin/channels", get(ad.handleChannels))
	mux.HandleFunc("GET /admin/channels/new", get(ad.handleChannelNew))
	mux.HandleFunc("POST /admin/channels", post(ad.handleChannelSave(true)))
	mux.HandleFunc("GET /admin/channels/{id}/edit", get(ad.handleChannelEdit))
	mux.HandleFunc("POST /admin/channels/{id}", post(ad.handleChannelSave(false)))
	mux.HandleFunc("POST /admin/channels/{id}/delete", post(ad.handleChannelDelete))
	mux.HandleFunc("POST /admin/channels/{id}/toggle", post(ad.handleChannelToggle))

	mux.HandleFunc("GET /admin/merchants", get(ad.handleMerchants))
	mux.HandleFunc("GET /admin/merchants/new", get(ad.handleMerchantNew))
	mux.HandleFunc("POST /admin/merchants", post(ad.handleMerchantSave(true)))
	mux.HandleFunc("GET /admin/merchants/{pid}/edit", get(ad.handleMerchantEdit))
	mux.HandleFunc("POST /admin/merchants/{pid}", post(ad.handleMerchantSave(false)))
	mux.HandleFunc("POST /admin/merchants/{pid}/delete", post(ad.handleMerchantDelete))
	mux.HandleFunc("POST /admin/merchants/{pid}/toggle", post(ad.handleMerchantToggle))

	mux.HandleFunc("GET /admin/rules", get(ad.handleRules))
	mux.HandleFunc("GET /admin/rules/new", get(ad.handleRuleNew))
	mux.HandleFunc("POST /admin/rules", post(ad.handleRuleSave(true)))
	mux.HandleFunc("GET /admin/rules/{id}/edit", get(ad.handleRuleEdit))
	mux.HandleFunc("POST /admin/rules/{id}", post(ad.handleRuleSave(false)))
	mux.HandleFunc("POST /admin/rules/{id}/delete", post(ad.handleRuleDelete))
	mux.HandleFunc("POST /admin/rules/{id}/toggle", post(ad.handleRuleToggle))

	mux.HandleFunc("GET /admin/settings", get(ad.handleSettings))
	mux.HandleFunc("POST /admin/settings", post(ad.handleSettingsSave))
}

// ---------- 通用页面数据 ----------

type BaseView struct {
	SiteName string
	Title    string
	Nav      string
	CSRF     string
	Username string
	Version  string
	Success  string
	Error    string
	Now      int64
}

func (ad *Admin) baseView(r *http.Request, title, nav string) BaseView {
	st, _ := ad.app.store.GetSettings(r.Context())
	site := strings.TrimSpace(st.SiteName)
	if site == "" {
		site = "EPay 聚合支付"
	}
	b := BaseView{
		SiteName: site,
		Title:    title,
		Nav:      nav,
		Version:  Version,
		Now:      time.Now().Unix(),
		Success:  TruncateRunes(r.URL.Query().Get("ok"), 300),
		Error:    TruncateRunes(r.URL.Query().Get("err"), 300),
	}
	if s := sessionFrom(r); s != nil {
		b.CSRF = s.CSRF
		b.Username = s.Username
	}
	return b
}

func (ad *Admin) pageData(r *http.Request, title, nav string, extra map[string]any) map[string]any {
	data := make(map[string]any, len(extra)+1)
	for k, v := range extra {
		data[k] = v
	}
	data["Base"] = ad.baseView(r, title, nav)
	return data
}

func (ad *Admin) render(w http.ResponseWriter, r *http.Request, status int, page, title, nav string, extra map[string]any) {
	data := ad.pageData(r, title, nav, extra)
	ad.app.tpl.RenderPage(w, status, page, data)
}

func (ad *Admin) renderWithError(w http.ResponseWriter, r *http.Request, status int, page, title, nav, errMsg string, extra map[string]any) {
	data := ad.pageData(r, title, nav, extra)
	if base, ok := data["Base"].(BaseView); ok {
		base.Error = errMsg
		data["Base"] = base
	}
	ad.app.tpl.RenderPage(w, status, page, data)
}

func (ad *Admin) redirectMsg(w http.ResponseWriter, r *http.Request, target, okMsg, errMsg string) {
	q := url.Values{}
	if okMsg != "" {
		q.Set("ok", okMsg)
	}
	if errMsg != "" {
		q.Set("err", errMsg)
	}
	to := ad.app.cfg.Path(target)
	if enc := q.Encode(); enc != "" {
		to += "?" + enc
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (ad *Admin) fail(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	back := ""
	if sessionFrom(r) != nil {
		back = ad.app.cfg.Path("/admin")
	}
	ad.app.tpl.RenderError(w, status, title, msg, back, "返回管理后台")
}

// ---------- 登录 / 退出 ----------

func (ad *Admin) loginPageData(r *http.Request, errMsg, username string) map[string]any {
	st, _ := ad.app.store.GetSettings(r.Context())
	site := strings.TrimSpace(st.SiteName)
	if site == "" {
		site = "EPay 聚合支付"
	}
	return map[string]any{
		"SiteName": site,
		"Error":    errMsg,
		"Username": username,
		"Version":  Version,
		"Year":     time.Now().Year(),
	}
}

func (ad *Admin) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if ad.currentSession(r) != nil {
		http.Redirect(w, r, ad.app.cfg.Path("/admin"), http.StatusFound)
		return
	}
	ad.app.tpl.RenderLogin(w, http.StatusOK, ad.loginPageData(r, "", ""))
}

func (ad *Admin) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	}
	if err := r.ParseForm(); err != nil {
		ad.app.tpl.RenderLogin(w, http.StatusBadRequest, ad.loginPageData(r, "请求格式错误", ""))
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	if username == "" || password == "" {
		ad.app.tpl.RenderLogin(w, http.StatusUnauthorized, ad.loginPageData(r, "请输入用户名和密码", username))
		return
	}
	hash, ok, err := ad.app.store.GetAdminHash(r.Context(), username)
	if err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "登录失败", "读取管理员信息失败")
		return
	}
	if !ok || !VerifyPassword(hash, password) {
		time.Sleep(300 * time.Millisecond)
		log.Printf("[admin] 登录失败 username=%s ip=%s", username, clientIP(r))
		ad.app.tpl.RenderLogin(w, http.StatusUnauthorized, ad.loginPageData(r, "用户名或密码不正确", username))
		return
	}
	if _, err := ad.createSession(w, r, username); err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "登录失败", "创建会话失败")
		return
	}
	log.Printf("[admin] 登录成功 username=%s ip=%s", username, clientIP(r))
	http.Redirect(w, r, ad.app.cfg.Path("/admin"), http.StatusSeeOther)
}

func (ad *Admin) handleLogout(w http.ResponseWriter, r *http.Request) {
	ad.clearSession(w, r)
	http.Redirect(w, r, ad.app.cfg.Path("/admin/login"), http.StatusSeeOther)
}

// ---------- 概览 ----------

func (ad *Admin) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	stats, trend, err := ad.app.store.LoadDashboard(ctx, time.Now())
	if err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "加载失败", "读取统计数据失败")
		return
	}
	recent, _ := ad.app.store.ListRecentOrders(ctx, 8)
	channels, _ := ad.app.store.ListChannels(ctx)
	ad.render(w, r, http.StatusOK, "dashboard", "概览", "dashboard", map[string]any{
		"Stats":    stats,
		"Trend":    trend,
		"Recent":   recent,
		"Channels": channels,
	})
}

// ---------- 订单 ----------

type pageLink struct {
	Page   int
	URL    string
	Active bool
}

func (ad *Admin) handleOrders(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	f := OrderFilter{
		Keyword:   strings.TrimSpace(q.Get("q")),
		Status:    strings.TrimSpace(q.Get("status")),
		Type:      strings.TrimSpace(q.Get("type")),
		ChannelID: strings.TrimSpace(q.Get("channel_id")),
		Page:      1,
		Size:      50,
	}
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p > 0 {
		f.Page = p
	}
	switch q.Get("size") {
	case "20":
		f.Size = 20
	case "100":
		f.Size = 100
	default:
		f.Size = 50
	}
	if f.Status != StatusPending && f.Status != StatusPaid && f.Status != StatusClosed {
		f.Status = ""
	}
	orders, total, err := ad.app.store.ListOrders(ctx, f)
	if err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "加载失败", "读取订单列表失败")
		return
	}
	totalPages := (total + f.Size - 1) / f.Size
	if totalPages < 1 {
		totalPages = 1
	}
	if f.Page > totalPages {
		f.Page = totalPages
		orders, total, err = ad.app.store.ListOrders(ctx, f)
		if err != nil {
			ad.fail(w, r, http.StatusInternalServerError, "加载失败", "读取订单列表失败")
			return
		}
	}
	channels, _ := ad.app.store.ListChannels(ctx)

	pageURL := func(page int) string {
		v := url.Values{}
		if f.Keyword != "" {
			v.Set("q", f.Keyword)
		}
		if f.Status != "" {
			v.Set("status", f.Status)
		}
		if f.Type != "" {
			v.Set("type", f.Type)
		}
		if f.ChannelID != "" {
			v.Set("channel_id", f.ChannelID)
		}
		v.Set("size", strconv.Itoa(f.Size))
		v.Set("page", strconv.Itoa(page))
		return ad.app.cfg.Path("/admin/orders") + "?" + v.Encode()
	}
	var links []pageLink
	start, end := f.Page-2, f.Page+2
	if start < 1 {
		start = 1
	}
	if end > totalPages {
		end = totalPages
	}
	for p := start; p <= end; p++ {
		links = append(links, pageLink{Page: p, URL: pageURL(p), Active: p == f.Page})
	}
	prevURL, nextURL := "", ""
	if f.Page > 1 {
		prevURL = pageURL(f.Page - 1)
	}
	if f.Page < totalPages {
		nextURL = pageURL(f.Page + 1)
	}
	ad.render(w, r, http.StatusOK, "orders", "订单", "orders", map[string]any{
		"Orders": orders, "Total": total, "Page": f.Page, "Size": f.Size, "TotalPages": totalPages,
		"Q": f.Keyword, "Status": f.Status, "Type": f.Type, "ChannelID": f.ChannelID,
		"Channels": channels, "Links": links, "PrevURL": prevURL, "NextURL": nextURL,
	})
}

func (ad *Admin) handleOrderDetail(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tradeNo := r.PathValue("trade")
	o, err := ad.app.store.GetOrderByTradeNo(ctx, tradeNo)
	if errors.Is(err, ErrNotFound) {
		ad.fail(w, r, http.StatusNotFound, "订单不存在", "未找到订单 "+tradeNo)
		return
	}
	if err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "加载失败", "读取订单失败")
		return
	}
	events, _ := ad.app.store.ListOrderEvents(ctx, tradeNo, 300)
	m, merr := ad.app.store.GetMerchant(ctx, o.PID)
	channel, _ := ad.app.store.GetChannel(ctx, o.ChannelID)
	ad.render(w, r, http.StatusOK, "order_detail", "订单详情", "orders", map[string]any{
		"Order": o, "Events": events, "Merchant": m, "HasMerchant": merr == nil,
		"Channel": channel, "SignedReturnURL": ad.app.SignedReturnURL(ctx, o),
	})
}

func (ad *Admin) handleOrderAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		tradeNo := r.PathValue("trade")
		o, err := ad.app.store.GetOrderByTradeNo(ctx, tradeNo)
		if err != nil {
			ad.redirectMsg(w, r, "/admin/orders", "", "订单不存在")
			return
		}
		detail := "/admin/orders/" + url.PathEscape(tradeNo)
		switch action {
		case "notify":
			if o.Status != StatusPaid {
				ad.redirectMsg(w, r, detail, "", "只有已支付订单可以重发回调")
				return
			}
			if strings.TrimSpace(o.NotifyURL) == "" {
				ad.redirectMsg(w, r, detail, "", "该订单没有 notify_url")
				return
			}
			ok, err := ad.app.store.ResetNotify(ctx, tradeNo, time.Now().Unix())
			if err != nil || !ok {
				ad.redirectMsg(w, r, detail, "", "重置回调状态失败")
				return
			}
			ad.app.addEvent(ctx, tradeNo, "notify_manual", "管理员触发重发回调", "已重置回调计数并加入队列")
			if ad.app.notifier != nil {
				ad.app.notifier.Trigger(tradeNo)
			}
			ad.redirectMsg(w, r, detail, "已重新触发商户回调", "")
		case "paid":
			if o.Status == StatusPaid {
				ad.redirectMsg(w, r, detail, "", "订单已经是已支付状态")
				return
			}
			changed, _, err := ad.app.ApplyPayment(ctx, tradeNo, 0, "ADMIN-"+RandomHex(4), "admin")
			if err != nil || !changed {
				ad.redirectMsg(w, r, detail, "", "标记已付失败")
				return
			}
			ad.redirectMsg(w, r, detail, "已手动标记为已支付并触发回调", "")
		case "close":
			if o.Status != StatusPending {
				ad.redirectMsg(w, r, detail, "", "只有待支付订单可以关闭")
				return
			}
			if _, err := ad.app.CloseOrder(ctx, tradeNo, "管理员手动关闭"); err != nil {
				ad.redirectMsg(w, r, detail, "", "关闭失败: "+err.Error())
				return
			}
			ad.redirectMsg(w, r, detail, "订单已关闭", "")
		case "sync":
			if o.Status == StatusPaid {
				ad.redirectMsg(w, r, detail, "", "订单已支付，无需同步")
				return
			}
			if strings.TrimSpace(o.ChannelID) == "" {
				ad.redirectMsg(w, r, detail, "", "订单尚未派单，没有可查询的渠道")
				return
			}
			qctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			res, qerr := ad.app.QueryOrderChannel(qctx, o)
			cancel()
			if qerr != nil {
				ad.redirectMsg(w, r, detail, "", "查单失败: "+cleanProviderMessage(qerr.Error()))
				return
			}
			if res.Paid {
				if res.AmountFen > 0 && res.AmountFen != o.AmountFen {
					ad.redirectMsg(w, r, detail, "", fmt.Sprintf("渠道已支付但金额不一致（订单 ¥%s，渠道 ¥%s）", o.Money(), FenToYuan(res.AmountFen)))
					return
				}
				changed, _, aerr := ad.app.ApplyPayment(ctx, tradeNo, res.AmountFen, res.UpstreamNo, "query")
				if aerr != nil {
					ad.redirectMsg(w, r, detail, "", "同步入账失败: "+aerr.Error())
					return
				}
				if changed {
					ad.app.addEvent(ctx, tradeNo, "reconcile_paid", "管理员查单补记成功", "渠道单号："+res.UpstreamNo)
					ad.redirectMsg(w, r, detail, "同步成功：订单已支付", "")
				} else {
					ad.redirectMsg(w, r, detail, "订单已是已支付状态", "")
				}
				return
			}
			if res.Closed {
				if o.Status == StatusPending {
					changed, cerr := ad.app.store.CloseOrderPending(ctx, tradeNo, time.Now().Unix())
					if cerr != nil {
						ad.redirectMsg(w, r, detail, "", "关闭本地订单失败")
						return
					}
					if changed {
						ad.app.addEvent(ctx, tradeNo, "closed", "同步关闭本地订单", "渠道侧返回已关闭")
					}
				}
				ad.redirectMsg(w, r, detail, "渠道侧已关闭，本地订单已同步关闭", "")
				return
			}
			ad.redirectMsg(w, r, detail, "渠道侧仍为待支付", "")
		}
	}
}

// ---------- 渠道 ----------

func (ad *Admin) handleChannels(w http.ResponseWriter, r *http.Request) {
	channels, err := ad.app.store.ListChannels(r.Context())
	if err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "加载失败", "读取渠道列表失败")
		return
	}
	ad.render(w, r, http.StatusOK, "channels", "支付渠道", "channels", map[string]any{"Channels": channels})
}

type channelFormState struct {
	IsEdit   bool
	ID       string
	Kind     string
	Action   string
	Title    string
	Name     string
	Code     string
	Enabled  bool
	Priority int
	PayTypes string

	AppID          string
	MchID          string
	SerialNo       string
	PlatformSerial string
	WechatAPIBase  string
	AlipayGateway  string
	AlipayMode     string
	GatewayURL     string
	UpstreamPID    string

	PrivateKey        string
	PlatformPublicKey string
	APIv3Key          string
	MPSecret          string
	UpstreamKey       string

	HasPrivateKey        bool
	HasPlatformPublicKey bool
	HasAPIv3Key          bool
	HasMPSecret          bool
	HasUpstreamKey       bool
}

func (s channelFormState) toData(base BaseView) map[string]any {
	return map[string]any{
		"Base": base, "IsEdit": s.IsEdit, "ID": s.ID, "Kind": s.Kind, "KindLabel": KindText(s.Kind),
		"Action": s.Action, "Title": s.Title, "Name": s.Name, "Code": s.Code, "Enabled": s.Enabled, "Priority": s.Priority,
		"PayTypes": s.PayTypes, "AppID": s.AppID, "MchID": s.MchID, "SerialNo": s.SerialNo,
		"PlatformSerial": s.PlatformSerial, "WechatAPIBase": s.WechatAPIBase, "AlipayGateway": s.AlipayGateway,
		"AlipayMode": s.AlipayMode, "GatewayURL": s.GatewayURL, "UpstreamPID": s.UpstreamPID,
		"PrivateKey": s.PrivateKey, "PlatformPublicKey": s.PlatformPublicKey, "APIv3Key": s.APIv3Key, "MPSecret": s.MPSecret,
		"UpstreamKey": s.UpstreamKey, "HasPrivateKey": s.HasPrivateKey,
		"HasPlatformPublicKey": s.HasPlatformPublicKey, "HasAPIv3Key": s.HasAPIv3Key, "HasMPSecret": s.HasMPSecret,
		"HasUpstreamKey": s.HasUpstreamKey,
	}
}

func channelStateFromChannel(ch *Channel) channelFormState {
	cfg := ch.Config
	mode := cfg.AlipayMode
	if mode == "" {
		mode = "auto"
	}
	gateway := cfg.AlipayGateway
	if gateway == "" {
		gateway = defaultAlipayGateway
	}
	return channelFormState{
		IsEdit: true, ID: ch.ID, Kind: ch.Kind, Action: "/admin/channels/" + ch.ID, Title: "编辑渠道",
		Name: ch.Name, Code: ch.Code, Enabled: ch.Enabled, Priority: ch.Priority, PayTypes: ch.PayTypes,
		AppID: cfg.AppID, MchID: cfg.MchID, SerialNo: cfg.SerialNo, PlatformSerial: cfg.PlatformSerial,
		WechatAPIBase: cfg.WechatAPIBase, AlipayGateway: gateway, AlipayMode: mode,
		GatewayURL: cfg.GatewayURL, UpstreamPID: cfg.PID,
		HasPrivateKey: cfg.PrivateKey != "", HasPlatformPublicKey: cfg.PlatformPublicKey != "",
		HasAPIv3Key: cfg.APIv3Key != "", HasMPSecret: cfg.MPSecret != "", HasUpstreamKey: cfg.Key != "",
	}
}

func newChannelState(kind string) channelFormState {
	st := channelFormState{
		IsEdit: false, Kind: kind, Action: "/admin/channels", Title: "新增渠道",
		Enabled: true, Priority: 100,
	}
	switch kind {
	case KindEpay:
		st.PayTypes = "wxpay,alipay"
	case KindAlipay:
		st.AlipayGateway = defaultAlipayGateway
		st.AlipayMode = "auto"
	}
	return st
}

func (ad *Admin) renderChannelForm(w http.ResponseWriter, r *http.Request, status int, st channelFormState, errMsg string) {
	base := ad.baseView(r, st.Title, "channels")
	base.Error = errMsg
	ad.app.tpl.RenderPage(w, status, "channel_form", st.toData(base))
}

func (ad *Admin) handleChannelNew(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if !ChannelKindValid(kind) {
		ad.redirectMsg(w, r, "/admin/channels", "", "请选择要新增的渠道类型")
		return
	}
	st := newChannelState(kind)
	ad.renderChannelForm(w, r, http.StatusOK, st, "")
}

func (ad *Admin) handleChannelEdit(w http.ResponseWriter, r *http.Request) {
	ch, err := ad.app.store.GetChannel(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		ad.redirectMsg(w, r, "/admin/channels", "", "渠道不存在")
		return
	}
	if err != nil {
		ad.redirectMsg(w, r, "/admin/channels", "", "读取渠道失败")
		return
	}
	ad.renderChannelForm(w, r, http.StatusOK, channelStateFromChannel(ch), "")
}

func parseCheckbox(form url.Values, key string) bool {
	_, ok := form[key]
	return ok
}

func (ad *Admin) handleChannelSave(create bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if err := r.ParseForm(); err != nil {
			ad.fail(w, r, http.StatusBadRequest, "请求错误", "表单解析失败")
			return
		}
		var existing *Channel
		if !create {
			var err error
			existing, err = ad.app.store.GetChannel(ctx, r.PathValue("id"))
			if errors.Is(err, ErrNotFound) {
				ad.redirectMsg(w, r, "/admin/channels", "", "渠道不存在")
				return
			}
			if err != nil {
				ad.redirectMsg(w, r, "/admin/channels", "", "读取渠道失败")
				return
			}
		}
		kind := strings.TrimSpace(r.PostFormValue("kind"))
		if existing != nil {
			if kind != "" && kind != existing.Kind {
				ad.redirectMsg(w, r, "/admin/channels", "", "渠道类型不可修改")
				return
			}
			kind = existing.Kind
		}
		if !ChannelKindValid(kind) {
			ad.redirectMsg(w, r, "/admin/channels", "", "渠道类型无效")
			return
		}
		st := newChannelState(kind)
		if existing != nil {
			st = channelStateFromChannel(existing)
		}
		st.Name = strings.TrimSpace(r.PostFormValue("name"))
		st.Code = strings.ToLower(strings.TrimSpace(r.PostFormValue("code")))
		st.Enabled = parseCheckbox(r.PostForm, "enabled")
		st.Priority = 100
		if raw := strings.TrimSpace(r.PostFormValue("priority")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				ad.renderChannelForm(w, r, http.StatusBadRequest, st, "优先级必须是整数")
				return
			}
			st.Priority = n
		}
		st.AppID = strings.TrimSpace(r.PostFormValue("app_id"))
		st.MchID = strings.TrimSpace(r.PostFormValue("mch_id"))
		st.SerialNo = strings.TrimSpace(r.PostFormValue("serial_no"))
		st.PlatformSerial = strings.TrimSpace(r.PostFormValue("platform_serial"))
		st.WechatAPIBase = strings.TrimSpace(r.PostFormValue("wechat_api_base"))
		st.AlipayGateway = strings.TrimSpace(r.PostFormValue("alipay_gateway"))
		st.AlipayMode = strings.TrimSpace(r.PostFormValue("alipay_mode"))
		st.GatewayURL = strings.TrimSpace(r.PostFormValue("gateway_url"))
		st.UpstreamPID = strings.TrimSpace(r.PostFormValue("upstream_pid"))
		st.PayTypes = strings.TrimSpace(r.PostFormValue("pay_types"))
		st.PrivateKey = strings.TrimSpace(r.PostFormValue("private_key"))
		st.PlatformPublicKey = strings.TrimSpace(r.PostFormValue("platform_public_key"))
		st.APIv3Key = strings.TrimSpace(r.PostFormValue("api_v3_key"))
		st.MPSecret = strings.TrimSpace(r.PostFormValue("mp_secret"))
		st.UpstreamKey = strings.TrimSpace(r.PostFormValue("upstream_key"))

		formError := func(msg string) {
			ad.renderChannelForm(w, r, http.StatusBadRequest, st, msg)
		}
		if st.Name == "" {
			formError("请填写渠道名称")
			return
		}
		if len([]rune(st.Name)) > 60 {
			formError("渠道名称不能超过 60 个字符")
			return
		}
		if kind != KindEpay {
			st.Code = ""
		}
		if st.Code != "" {
			if !channelCodePattern.MatchString(st.Code) {
				formError("渠道编码只能由 1–32 位小写字母、数字或下划线组成，且以字母或数字开头")
				return
			}
			allChannels, _ := ad.app.store.ListChannels(ctx)
			for _, other := range allChannels {
				if existing != nil && other.ID == existing.ID {
					continue
				}
				if strings.EqualFold(other.Code, st.Code) {
					formError("渠道编码已被其他渠道使用: " + st.Code)
					return
				}
			}
		}
		if st.Priority < 0 || st.Priority > 9999 {
			formError("优先级只能是 0–9999 的整数（数字越小越优先）")
			return
		}
		cfg := ChannelConfig{}
		if existing != nil {
			cfg = existing.Config
		}
		switch kind {
		case KindWechat:
			st.PayTypes = "wxpay"
			cfg.AppID = st.AppID
			cfg.MchID = st.MchID
			cfg.SerialNo = st.SerialNo
			cfg.PlatformSerial = st.PlatformSerial
			cfg.WechatAPIBase = st.WechatAPIBase
			if st.PrivateKey != "" {
				cfg.PrivateKey = st.PrivateKey
			}
			if st.PlatformPublicKey != "" {
				cfg.PlatformPublicKey = st.PlatformPublicKey
			}
			if st.APIv3Key != "" {
				cfg.APIv3Key = st.APIv3Key
			}
			if st.MPSecret != "" {
				cfg.MPSecret = st.MPSecret
			}
		case KindAlipay:
			st.PayTypes = "alipay"
			cfg.AppID = st.AppID
			cfg.AlipayGateway = st.AlipayGateway
			cfg.AlipayMode = st.AlipayMode
			if cfg.AlipayGateway == "" {
				cfg.AlipayGateway = defaultAlipayGateway
				st.AlipayGateway = defaultAlipayGateway
			}
			if st.PrivateKey != "" {
				cfg.PrivateKey = st.PrivateKey
			}
			if st.PlatformPublicKey != "" {
				cfg.PlatformPublicKey = st.PlatformPublicKey
			}
		case KindEpay:
			normalized, err := NormalizeTypeList(st.PayTypes, true)
			if err != nil {
				formError("支持的支付方式无效: " + err.Error())
				return
			}
			st.PayTypes = normalized
			gateway, err := normalizeUpstreamGateway(st.GatewayURL)
			if err != nil {
				formError("网关地址无效: " + err.Error())
				return
			}
			cfg.GatewayURL = gateway
			st.GatewayURL = gateway
			cfg.PID = st.UpstreamPID
			if st.UpstreamKey != "" {
				cfg.Key = st.UpstreamKey
			}
		}
		if err := validateChannel(kind, cfg); err != nil {
			formError(err.Error())
			return
		}
		now := time.Now().Unix()
		ch := Channel{
			Name: st.Name, Code: st.Code, Kind: kind, Enabled: st.Enabled, Priority: st.Priority,
			PayTypes: st.PayTypes, Config: cfg, CreatedAt: now, UpdatedAt: now,
		}
		if existing != nil {
			ch.ID = existing.ID
			ch.CreatedAt = existing.CreatedAt
			ch.UpdatedAt = now
		} else {
			for attempt := 0; attempt < 5; attempt++ {
				ch.ID = "ch_" + RandomHex(4)
				if _, err := ad.app.store.GetChannel(ctx, ch.ID); errors.Is(err, ErrNotFound) {
					break
				}
			}
		}
		if err := ad.app.store.SaveChannel(ctx, ch, create); err != nil {
			formError("保存渠道失败: " + err.Error())
			return
		}
		msg := "支付渠道已更新"
		if create {
			msg = "支付渠道已创建"
		}
		log.Printf("[admin] %s channel id=%s kind=%s by=%s", msg, ch.ID, ch.Kind, sessionFrom(r).Username)
		ad.redirectMsg(w, r, "/admin/channels", msg, "")
	}
}

func (ad *Admin) handleChannelDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	count, err := ad.app.store.CountOrdersByChannel(ctx, id)
	if err != nil {
		ad.redirectMsg(w, r, "/admin/channels", "", "读取渠道订单数失败")
		return
	}
	if count > 0 {
		ad.redirectMsg(w, r, "/admin/channels", "", fmt.Sprintf("该渠道已有 %d 笔订单记录，不能删除；请改为停用", count))
		return
	}
	if err := ad.app.store.DeleteChannel(ctx, id); err != nil {
		ad.redirectMsg(w, r, "/admin/channels", "", "删除渠道失败")
		return
	}
	log.Printf("[admin] 删除渠道 id=%s by=%s", id, sessionFrom(r).Username)
	ad.redirectMsg(w, r, "/admin/channels", "支付渠道已删除", "")
}

func (ad *Admin) handleChannelToggle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ch, err := ad.app.store.GetChannel(ctx, r.PathValue("id"))
	if err != nil {
		ad.redirectMsg(w, r, "/admin/channels", "", "渠道不存在")
		return
	}
	if err := ad.app.store.SetChannelEnabled(ctx, ch.ID, !ch.Enabled, time.Now().Unix()); err != nil {
		ad.redirectMsg(w, r, "/admin/channels", "", "更新渠道状态失败")
		return
	}
	msg := "渠道已停用"
	if !ch.Enabled {
		msg = "渠道已启用"
	}
	ad.redirectMsg(w, r, "/admin/channels", msg, "")
}

// ---------- 商户 ----------

func (ad *Admin) handleMerchants(w http.ResponseWriter, r *http.Request) {
	merchants, err := ad.app.store.ListMerchants(r.Context())
	if err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "加载失败", "读取商户列表失败")
		return
	}
	ad.render(w, r, http.StatusOK, "merchants", "商户接入", "merchants", map[string]any{
		"Merchants": merchants, "APIBase": ad.app.PublicBase(r),
	})
}

type merchantFormState struct {
	IsEdit         bool
	PID            string
	Name           string
	Secret         string
	SignType       string
	RSAPublicKey   string
	RSAPrivateKey  string
	AllowedDomains string
	AllowedTypes   string
	Enabled        bool
	Action         string
	Title          string
}

func (s merchantFormState) toData(base BaseView) map[string]any {
	return map[string]any{
		"Base": base, "IsEdit": s.IsEdit, "PID": s.PID, "Name": s.Name, "Secret": s.Secret,
		"SignType": s.SignType, "RSAPublicKey": s.RSAPublicKey, "RSAPrivateKey": s.RSAPrivateKey, "AllowedDomains": s.AllowedDomains,
		"AllowedTypes": s.AllowedTypes, "Enabled": s.Enabled, "Action": s.Action, "Title": s.Title,
	}
}

func (ad *Admin) renderMerchantForm(w http.ResponseWriter, r *http.Request, status int, st merchantFormState, errMsg string) {
	base := ad.baseView(r, st.Title, "merchants")
	base.Error = errMsg
	data := st.toData(base)
	if pub, err := ad.app.platformRSAPublicKeyPEM(r.Context()); err == nil {
		data["PlatformRSAPublicKey"] = pub
	}
	ad.app.tpl.RenderPage(w, status, "merchant_form", data)
}

func (ad *Admin) handleMerchantNew(w http.ResponseWriter, r *http.Request) {
	st := merchantFormState{IsEdit: false, SignType: "md5", AllowedTypes: "*", Enabled: true, Action: "/admin/merchants", Title: "新增商户"}
	ad.renderMerchantForm(w, r, http.StatusOK, st, "")
}

func (ad *Admin) handleMerchantEdit(w http.ResponseWriter, r *http.Request) {
	m, err := ad.app.store.GetMerchant(r.Context(), r.PathValue("pid"))
	if err != nil {
		ad.redirectMsg(w, r, "/admin/merchants", "", "商户不存在")
		return
	}
	st := merchantFormState{
		IsEdit: true, PID: m.PID, Name: m.Name, Secret: m.Secret, SignType: m.EffectiveSignType(),
		RSAPublicKey: m.RSAPublicKey, RSAPrivateKey: m.RSAPrivateKey, AllowedDomains: m.AllowedDomains, AllowedTypes: m.AllowedTypes,
		Enabled: m.Enabled, Action: "/admin/merchants/" + m.PID, Title: "编辑商户",
	}
	ad.renderMerchantForm(w, r, http.StatusOK, st, "")
}

var pidPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
var channelCodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,31}$`)

func randomNumericPID(ctx context.Context, store *Store) string {
	for i := 0; i < 50; i++ {
		n := 10000 + rand.Intn(90000)
		pid := strconv.Itoa(n)
		if _, err := store.GetMerchant(ctx, pid); errors.Is(err, ErrNotFound) {
			return pid
		}
	}
	return ""
}

func validateMerchantSecret(s string) error {
	if len(s) < 8 || len(s) > 128 {
		return errors.New("商户密钥长度需为 8–128 个字符")
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("商户密钥不能包含空白或控制字符")
		}
	}
	return nil
}

func (ad *Admin) handleMerchantSave(create bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if err := r.ParseForm(); err != nil {
			ad.fail(w, r, http.StatusBadRequest, "请求错误", "表单解析失败")
			return
		}
		var existing *Merchant
		if !create {
			var err error
			existing, err = ad.app.store.GetMerchant(ctx, r.PathValue("pid"))
			if err != nil {
				ad.redirectMsg(w, r, "/admin/merchants", "", "商户不存在")
				return
			}
		}
		st := merchantFormState{
			IsEdit: !create, Name: strings.TrimSpace(r.PostFormValue("name")),
			Secret:         strings.TrimSpace(r.PostFormValue("secret")),
			SignType:       strings.ToLower(strings.TrimSpace(r.PostFormValue("sign_type"))),
			RSAPublicKey:   strings.TrimSpace(r.PostFormValue("rsa_public_key")),
			RSAPrivateKey:  strings.TrimSpace(r.PostFormValue("rsa_private_key")),
			AllowedDomains: strings.TrimSpace(r.PostFormValue("allowed_domains")),
			AllowedTypes:   strings.TrimSpace(r.PostFormValue("allowed_types")),
			Enabled:        parseCheckbox(r.PostForm, "enabled"),
		}
		if st.SignType == "" {
			if existing != nil {
				st.SignType = existing.EffectiveSignType()
			} else {
				st.SignType = "md5"
			}
		}
		if st.SignType != "md5" && st.SignType != "rsa" {
			st.SignType = "md5"
		}
		if create {
			st.PID = strings.TrimSpace(r.PostFormValue("pid"))
			st.Action, st.Title = "/admin/merchants", "新增商户"
		} else {
			st.PID = existing.PID
			st.Action, st.Title = "/admin/merchants/"+existing.PID, "编辑商户"
			if st.Secret == "" {
				st.Secret = existing.Secret
			}
			if st.RSAPublicKey == "" {
				st.RSAPublicKey = existing.RSAPublicKey
			}
			if st.RSAPrivateKey == "" {
				st.RSAPrivateKey = existing.RSAPrivateKey
			}
		}
		formError := func(msg string) {
			ad.renderMerchantForm(w, r, http.StatusBadRequest, st, msg)
		}
		if st.Name == "" {
			formError("请填写商户名称")
			return
		}
		if len([]rune(st.Name)) > 60 {
			formError("商户名称不能超过 60 个字符")
			return
		}
		if create {
			if st.PID == "" {
				st.PID = randomNumericPID(ctx, ad.app.store)
				if st.PID == "" {
					formError("自动生成商户号失败，请手动填写")
					return
				}
			}
			if !pidPattern.MatchString(st.PID) {
				formError("商户号只能由 1–32 位字母、数字、下划线或短横线组成")
				return
			}
			if _, err := ad.app.store.GetMerchant(ctx, st.PID); err == nil {
				formError("商户号已存在，请更换")
				return
			}
			if st.Secret == "" {
				st.Secret = RandomHex(16)
			}
		}
		if st.SignType == "rsa" {
			switch {
			case st.RSAPrivateKey != "":
				if existing != nil && existing.RSAPrivateKey != "" && st.RSAPrivateKey == existing.RSAPrivateKey &&
					st.RSAPublicKey != "" && st.RSAPublicKey != existing.RSAPublicKey {
					// 私钥未变、只改了公钥：若与旧私钥不匹配，则视为替换为外部密钥对，清空旧私钥。
					if _, err := ParseRSAPublicKey(st.RSAPublicKey); err != nil {
						formError("商户 RSA 公钥无效: " + err.Error())
						return
					}
					if !rsaKeyPairMatches(existing.RSAPrivateKey, st.RSAPublicKey) {
						st.RSAPrivateKey = ""
					}
				} else {
					pub, err := platformRSAPublicKeyPEM(st.RSAPrivateKey)
					if err != nil {
						formError("商户 RSA 私钥无效: " + err.Error())
						return
					}
					if st.RSAPublicKey != "" && st.RSAPublicKey != pub && (existing == nil || st.RSAPrivateKey != existing.RSAPrivateKey) {
						if _, err := ParseRSAPublicKey(st.RSAPublicKey); err == nil && !rsaKeyPairMatches(st.RSAPrivateKey, st.RSAPublicKey) {
							formError("商户 RSA 公钥与私钥不匹配")
							return
						}
					}
					st.RSAPublicKey = pub
				}
			case st.RSAPublicKey != "":
				if _, err := ParseRSAPublicKey(st.RSAPublicKey); err != nil {
					formError("商户 RSA 公钥无效: " + err.Error())
					return
				}
				if existing != nil && existing.RSAPrivateKey != "" && !rsaKeyPairMatches(existing.RSAPrivateKey, st.RSAPublicKey) &&
					st.RSAPublicKey != existing.RSAPublicKey {
					formError("商户 RSA 公钥与已保存私钥不匹配；如需更换密钥请同时粘贴新的私钥")
					return
				}
			default:
				if existing != nil && existing.RSAPublicKey != "" {
					st.RSAPublicKey = existing.RSAPublicKey
					st.RSAPrivateKey = existing.RSAPrivateKey
				} else {
					priv, pub, err := generateRSAKeyPairPEM()
					if err != nil {
						formError("生成商户 RSA 密钥对失败: " + err.Error())
						return
					}
					st.RSAPrivateKey, st.RSAPublicKey = priv, pub
				}
			}
		}
		if st.Secret == "" {
			st.Secret = RandomHex(16)
		}
		if err := validateMerchantSecret(st.Secret); err != nil {
			formError(err.Error())
			return
		}
		allowed := st.AllowedTypes
		if allowed == "" {
			allowed = "*"
		}
		normalized, err := NormalizeTypeList(allowed, true)
		if err != nil {
			formError("允许的支付方式无效: " + err.Error())
			return
		}
		st.AllowedTypes = normalized
		normalizedDomains, err := NormalizeAllowedDomains(st.AllowedDomains)
		if err != nil {
			formError("准入域名无效: " + err.Error())
			return
		}
		st.AllowedDomains = normalizedDomains
		now := time.Now().Unix()
		m := Merchant{
			PID: st.PID, Name: st.Name, Secret: st.Secret, SignType: st.SignType,
			RSAPublicKey: st.RSAPublicKey, RSAPrivateKey: st.RSAPrivateKey, AllowedDomains: normalizedDomains,
			Enabled: st.Enabled, AllowedTypes: normalized, CreatedAt: now, UpdatedAt: now,
		}
		if existing != nil {
			m.CreatedAt = existing.CreatedAt
		}
		if err := ad.app.store.SaveMerchant(ctx, m, create); err != nil {
			formError("保存商户失败: " + err.Error())
			return
		}
		log.Printf("[admin] 保存商户 pid=%s create=%v by=%s", m.PID, create, sessionFrom(r).Username)
		if create {
			ad.redirectMsg(w, r, "/admin/merchants/"+url.PathEscape(m.PID)+"/edit", "商户已创建，请复制商户号与密钥并配置到业务系统", "")
		} else {
			ad.redirectMsg(w, r, "/admin/merchants/"+url.PathEscape(m.PID)+"/edit", "商户信息已更新", "")
		}
	}
}

func (ad *Admin) handleMerchantDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pid := r.PathValue("pid")
	count, err := ad.app.store.CountOrdersByPID(ctx, pid)
	if err != nil {
		ad.redirectMsg(w, r, "/admin/merchants", "", "读取商户订单数失败")
		return
	}
	if count > 0 {
		ad.redirectMsg(w, r, "/admin/merchants", "", fmt.Sprintf("该商户已有 %d 笔订单记录，不能删除；请改为停用", count))
		return
	}
	if err := ad.app.store.DeleteMerchant(ctx, pid); err != nil {
		ad.redirectMsg(w, r, "/admin/merchants", "", "删除商户失败")
		return
	}
	log.Printf("[admin] 删除商户 pid=%s by=%s", pid, sessionFrom(r).Username)
	ad.redirectMsg(w, r, "/admin/merchants", "商户已删除", "")
}

func (ad *Admin) handleMerchantToggle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m, err := ad.app.store.GetMerchant(ctx, r.PathValue("pid"))
	if err != nil {
		ad.redirectMsg(w, r, "/admin/merchants", "", "商户不存在")
		return
	}
	if err := ad.app.store.SetMerchantEnabled(ctx, m.PID, !m.Enabled, time.Now().Unix()); err != nil {
		ad.redirectMsg(w, r, "/admin/merchants", "", "更新商户状态失败")
		return
	}
	msg := "商户已停用"
	if !m.Enabled {
		msg = "商户已启用"
	}
	ad.redirectMsg(w, r, "/admin/merchants", msg, "")
}

// ---------- 商品名映射 ----------

type scopeOption struct {
	Value string
	Label string
}

func scopeOptions(channels []Channel) []scopeOption {
	opts := []scopeOption{
		{Value: "all", Label: "全部渠道"},
		{Value: KindWechat, Label: "微信支付直连"},
		{Value: KindAlipay, Label: "支付宝直连"},
		{Value: KindEpay, Label: "全部三方易支付渠道"},
	}
	for _, ch := range channels {
		opts = append(opts, scopeOption{Value: "channel:" + ch.ID, Label: "仅渠道：" + ch.Name + "（" + KindText(ch.Kind) + "）"})
	}
	return opts
}

func scopeLabel(scope string, opts []scopeOption) string {
	for _, o := range opts {
		if o.Value == scope {
			return o.Label
		}
	}
	if strings.HasPrefix(scope, "channel:") {
		return "已删除渠道 " + strings.TrimPrefix(scope, "channel:")
	}
	return scope
}

type ruleRow struct {
	Rule          NameRule
	ScopeLabel    string
	MerchantLabel string
}

func (ad *Admin) handleRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rules, err := ad.app.store.ListNameRules(ctx)
	if err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "加载失败", "读取商品名映射失败")
		return
	}
	channels, _ := ad.app.store.ListChannels(ctx)
	merchants, _ := ad.app.store.ListMerchants(ctx)
	merchantNames := map[string]string{}
	for _, m := range merchants {
		merchantNames[m.PID] = m.Name
	}
	opts := scopeOptions(channels)
	rows := make([]ruleRow, 0, len(rules))
	for _, rule := range rules {
		label := merchantNames[rule.MerchantPID]
		if label == "" {
			label = "未绑定商户"
		}
		rows = append(rows, ruleRow{Rule: rule, ScopeLabel: scopeLabel(rule.Scope, opts), MerchantLabel: label})
	}
	testName := strings.TrimSpace(r.URL.Query().Get("test_name"))
	testScope := strings.TrimSpace(r.URL.Query().Get("test_scope"))
	testPID := strings.TrimSpace(r.URL.Query().Get("test_pid"))
	if testPID == "" && len(merchants) > 0 {
		testPID = merchants[0].PID
	}
	if testScope == "" {
		testScope = "all"
	}
	var testResult map[string]any
	if testName != "" {
		kind, channelID := "", ""
		switch testScope {
		case "all":
		case KindWechat, KindAlipay, KindEpay:
			kind = testScope
		default:
			if strings.HasPrefix(testScope, "channel:") {
				cid := strings.TrimPrefix(testScope, "channel:")
				for _, ch := range channels {
					if ch.ID == cid {
						kind, channelID = ch.Kind, ch.ID
						break
					}
				}
			}
		}
		res := ResolveProductName(rules, testPID, testName, kind, channelID, "E20260101000000TEST", "1.00", "商品订单")
		matched := ""
		matchedID := int64(0)
		if res.Rule != nil {
			matched = res.Rule.Label
			matchedID = res.Rule.ID
		}
		testResult = map[string]any{
			"Original": testName, "Resolved": res.Name, "ScopeLabel": scopeLabel(testScope, opts),
			"Matched": res.Rule != nil, "RuleLabel": matched, "RuleID": matchedID,
		}
	}
	ad.render(w, r, http.StatusOK, "rules", "商品名映射", "rules", map[string]any{
		"Rules": rows, "ScopeOptions": opts, "Merchants": merchants,
		"TestName": testName, "TestScope": testScope, "TestPID": testPID, "TestResult": testResult,
	})
}

type ruleFormState struct {
	IsEdit      bool
	ID          int64
	MerchantPID string
	Label       string
	Source      string
	MatchType   string
	Target      string
	Scope       string
	Priority    int
	Enabled     bool
	Action      string
	Title       string
}

func (s ruleFormState) toData(base BaseView, opts []scopeOption, merchants []Merchant) map[string]any {
	return map[string]any{
		"Base": base, "IsEdit": s.IsEdit, "ID": s.ID, "MerchantPID": s.MerchantPID, "Merchants": merchants, "Label": s.Label, "Source": s.Source,
		"MatchType": s.MatchType, "Target": s.Target, "Scope": s.Scope, "Priority": s.Priority,
		"Enabled": s.Enabled, "Action": s.Action, "Title": s.Title, "ScopeOptions": opts,
	}
}

func (ad *Admin) renderRuleForm(w http.ResponseWriter, r *http.Request, status int, st ruleFormState, errMsg string) {
	channels, _ := ad.app.store.ListChannels(r.Context())
	merchants, _ := ad.app.store.ListMerchants(r.Context())
	if st.MerchantPID == "" && len(merchants) > 0 {
		st.MerchantPID = merchants[0].PID
	}
	opts := scopeOptions(channels)
	base := ad.baseView(r, st.Title, "rules")
	base.Error = errMsg
	ad.app.tpl.RenderPage(w, status, "rule_form", st.toData(base, opts, merchants))
}

func (ad *Admin) handleRuleNew(w http.ResponseWriter, r *http.Request) {
	st := ruleFormState{
		IsEdit: false, MatchType: "contains", Scope: "all", Priority: 100, Enabled: true,
		Action: "/admin/rules", Title: "新增商品名映射",
	}
	ad.renderRuleForm(w, r, http.StatusOK, st, "")
}

func (ad *Admin) handleRuleEdit(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		ad.redirectMsg(w, r, "/admin/rules", "", "映射规则不存在")
		return
	}
	rule, err := ad.app.store.GetNameRule(r.Context(), id)
	if err != nil {
		ad.redirectMsg(w, r, "/admin/rules", "", "映射规则不存在")
		return
	}
	st := ruleFormState{
		IsEdit: true, ID: rule.ID, Label: rule.Label, Source: rule.Source, MatchType: rule.MatchType,
		MerchantPID: rule.MerchantPID, Target: rule.Target, Scope: rule.Scope, Priority: rule.Priority, Enabled: rule.Enabled,
		Action: "/admin/rules/" + strconv.FormatInt(rule.ID, 10), Title: "编辑商品名映射",
	}
	ad.renderRuleForm(w, r, http.StatusOK, st, "")
}

func (ad *Admin) handleRuleSave(create bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if err := r.ParseForm(); err != nil {
			ad.fail(w, r, http.StatusBadRequest, "请求错误", "表单解析失败")
			return
		}
		var existing *NameRule
		if !create {
			id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
			if err != nil {
				ad.redirectMsg(w, r, "/admin/rules", "", "映射规则不存在")
				return
			}
			existing, err = ad.app.store.GetNameRule(ctx, id)
			if err != nil {
				ad.redirectMsg(w, r, "/admin/rules", "", "映射规则不存在")
				return
			}
		}
		st := ruleFormState{
			IsEdit: existing != nil, Label: strings.TrimSpace(r.PostFormValue("label")),
			MerchantPID: strings.TrimSpace(r.PostFormValue("merchant_pid")),
			Source:      strings.TrimSpace(r.PostFormValue("source")), MatchType: strings.TrimSpace(r.PostFormValue("match_type")),
			Target: strings.TrimSpace(r.PostFormValue("target")), Scope: strings.TrimSpace(r.PostFormValue("scope")),
			Priority: 100, Enabled: parseCheckbox(r.PostForm, "enabled"),
		}
		if raw := strings.TrimSpace(r.PostFormValue("priority")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				st.Action, st.Title = "/admin/rules", "新增商品名映射"
				if existing != nil {
					st.ID, st.Action, st.Title = existing.ID, "/admin/rules/"+strconv.FormatInt(existing.ID, 10), "编辑商品名映射"
				}
				ad.renderRuleForm(w, r, http.StatusBadRequest, st, "优先级必须是整数")
				return
			}
			st.Priority = n
		}
		if existing != nil {
			st.ID, st.Action, st.Title = existing.ID, "/admin/rules/"+strconv.FormatInt(existing.ID, 10), "编辑商品名映射"
		} else {
			st.Action, st.Title = "/admin/rules", "新增商品名映射"
		}
		formError := func(msg string) {
			ad.renderRuleForm(w, r, http.StatusBadRequest, st, msg)
		}
		if st.MerchantPID == "" {
			formError("请选择所属商户")
			return
		}
		if _, err := ad.app.store.GetMerchant(ctx, st.MerchantPID); err != nil {
			formError("所属商户不存在")
			return
		}
		if st.MatchType != "contains" && st.MatchType != "exact" && st.MatchType != "regex" {
			formError("匹配方式无效")
			return
		}
		if st.Source == "" {
			formError("请填写匹配内容")
			return
		}
		if len([]rune(st.Source)) > 200 {
			formError("匹配内容不能超过 200 个字符")
			return
		}
		if st.MatchType == "regex" {
			if _, err := compileRuleRegex(st.Source); err != nil {
				formError(err.Error())
				return
			}
		}
		if st.Target == "" {
			formError("请填写目标商品名")
			return
		}
		if len([]rune(st.Target)) > 120 {
			formError("目标商品名不能超过 120 个字符")
			return
		}
		if !ValidRuleScope(st.Scope) {
			formError("生效范围无效")
			return
		}
		if strings.HasPrefix(st.Scope, "channel:") {
			cid := strings.TrimPrefix(st.Scope, "channel:")
			if _, err := ad.app.store.GetChannel(ctx, cid); err != nil {
				formError("所选渠道不存在")
				return
			}
		}
		if st.Priority < 0 || st.Priority > 9999 {
			formError("优先级只能是 0–9999 的整数（数字越小越优先）")
			return
		}
		if len([]rune(st.Label)) > 60 {
			formError("备注名称不能超过 60 个字符")
			return
		}
		now := time.Now().Unix()
		rule := NameRule{
			MerchantPID: st.MerchantPID, Label: st.Label, Source: st.Source, MatchType: st.MatchType, Target: st.Target,
			Scope: st.Scope, Priority: st.Priority, Enabled: st.Enabled, CreatedAt: now, UpdatedAt: now,
		}
		if existing != nil {
			rule.ID = existing.ID
			rule.CreatedAt = existing.CreatedAt
			if err := ad.app.store.UpdateNameRule(ctx, &rule); err != nil {
				formError("保存映射规则失败: " + err.Error())
				return
			}
		} else {
			if err := ad.app.store.CreateNameRule(ctx, &rule); err != nil {
				formError("保存映射规则失败: " + err.Error())
				return
			}
		}
		log.Printf("[admin] 保存商品名映射 id=%d create=%v by=%s", rule.ID, create, sessionFrom(r).Username)
		ad.redirectMsg(w, r, "/admin/rules", "商品名映射已保存", "")
	}
}

func (ad *Admin) handleRuleDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		ad.redirectMsg(w, r, "/admin/rules", "", "映射规则不存在")
		return
	}
	if err := ad.app.store.DeleteNameRule(r.Context(), id); err != nil {
		ad.redirectMsg(w, r, "/admin/rules", "", "删除映射规则失败")
		return
	}
	ad.redirectMsg(w, r, "/admin/rules", "映射规则已删除", "")
}

func (ad *Admin) handleRuleToggle(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		ad.redirectMsg(w, r, "/admin/rules", "", "映射规则不存在")
		return
	}
	rule, err := ad.app.store.GetNameRule(r.Context(), id)
	if err != nil {
		ad.redirectMsg(w, r, "/admin/rules", "", "映射规则不存在")
		return
	}
	if err := ad.app.store.SetNameRuleEnabled(r.Context(), id, !rule.Enabled, time.Now().Unix()); err != nil {
		ad.redirectMsg(w, r, "/admin/rules", "", "更新映射状态失败")
		return
	}
	msg := "映射规则已停用"
	if !rule.Enabled {
		msg = "映射规则已启用"
	}
	ad.redirectMsg(w, r, "/admin/rules", msg, "")
}

// ---------- 系统设置 ----------

func (ad *Admin) settingsData(r *http.Request, st Settings) map[string]any {
	base := ad.baseView(r, "系统设置", "settings")
	baseNow := ad.app.PublicBase(r)
	effectiveBase := strings.TrimSpace(st.BaseURL)
	if effectiveBase == "" {
		effectiveBase = baseNow
	}
	warning := ""
	if st.BaseURL != "" && ad.app.cfg.PathPrefix != "" {
		u, err := url.Parse(st.BaseURL)
		if err == nil {
			if !strings.HasSuffix(strings.TrimRight(u.Path, "/"), ad.app.cfg.PathPrefix) {
				warning = "当前 PATH_PREFIX=" + ad.app.cfg.PathPrefix + "，对外访问地址通常应以 " + ad.app.cfg.PathPrefix + " 结尾，否则回调地址可能 404。"
			}
		}
	}
	platformPub := ""
	if strings.TrimSpace(st.PlatformRSAPrivateKey) != "" {
		if pub, err := platformRSAPublicKeyPEM(st.PlatformRSAPrivateKey); err == nil {
			platformPub = pub
		}
	}
	return map[string]any{
		"Base": base, "Settings": st, "BaseNow": baseNow, "EffectiveBase": effectiveBase,
		"BaseURLWarning":       warning,
		"PlatformRSAPublicKey": platformPub,
		"FrameAncestorsHeader": frameAncestorsCSP(st.AdminFrameAncestors),
		"Runtime": map[string]any{
			"ListenAddr": ad.app.cfg.ListenAddr, "DataDir": ad.app.cfg.DataDir,
			"PathPrefix": ad.app.cfg.PathPrefix, "Version": Version,
			"ReconcileInterval": ad.app.cfg.ReconcileInterval.String(),
			"SweepInterval":     ad.app.cfg.SweepInterval.String(),
			"AdminUsername":     ad.app.cfg.AdminUsername,
		},
	}
}

func (ad *Admin) handleSettings(w http.ResponseWriter, r *http.Request) {
	st, err := ad.app.store.GetSettings(r.Context())
	if err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "加载失败", "读取系统设置失败")
		return
	}
	ad.app.tpl.RenderPage(w, http.StatusOK, "settings", ad.settingsData(r, st))
}

func (ad *Admin) handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		ad.fail(w, r, http.StatusBadRequest, "请求错误", "表单解析失败")
		return
	}
	st, err := ad.app.store.GetSettings(ctx)
	if err != nil {
		ad.fail(w, r, http.StatusInternalServerError, "保存失败", "读取当前设置失败")
		return
	}
	st.SiteName = strings.TrimSpace(r.PostFormValue("site_name"))
	st.BaseURL = strings.TrimRight(strings.TrimSpace(r.PostFormValue("base_url")), "/")
	st.AutoClose = parseCheckbox(r.PostForm, "auto_close")
	st.DefaultOrderName = strings.TrimSpace(r.PostFormValue("default_order_name"))
	frameAncestors, frameErr := NormalizeFrameAncestors(r.PostFormValue("frame_ancestors"))
	if frameErr != nil {
		data := ad.settingsData(r, st)
		if base, ok := data["Base"].(BaseView); ok {
			base.Error = frameErr.Error()
			data["Base"] = base
		}
		ad.app.tpl.RenderPage(w, http.StatusBadRequest, "settings", data)
		return
	}
	st.AdminFrameAncestors = frameAncestors
	newRSAKey := strings.TrimSpace(r.PostFormValue("platform_rsa_private_key"))
	if newRSAKey != "" {
		if _, err := ParseRSAPrivateKey(newRSAKey); err != nil {
			data := ad.settingsData(r, st)
			if base, ok := data["Base"].(BaseView); ok {
				base.Error = "平台 RSA 私钥无效: " + err.Error()
				data["Base"] = base
			}
			ad.app.tpl.RenderPage(w, http.StatusBadRequest, "settings", data)
			return
		}
	}
	ttlRaw := strings.TrimSpace(r.PostFormValue("order_ttl_minutes"))
	minRaw := strings.TrimSpace(r.PostFormValue("min_amount"))

	saveError := func(msg string) {
		data := ad.settingsData(r, st)
		if base, ok := data["Base"].(BaseView); ok {
			base.Error = msg
			data["Base"] = base
		}
		ad.app.tpl.RenderPage(w, http.StatusBadRequest, "settings", data)
	}
	if st.SiteName == "" {
		saveError("请填写站点名称")
		return
	}
	if len([]rune(st.SiteName)) > 60 {
		saveError("站点名称不能超过 60 个字符")
		return
	}
	if st.BaseURL != "" {
		u, err := validateHTTPURL(st.BaseURL)
		if err != nil {
			saveError("对外访问地址无效: " + err.Error())
			return
		}
		if u.RawQuery != "" {
			saveError("对外访问地址不能包含查询参数")
			return
		}
	}
	ttl, err := strconv.Atoi(ttlRaw)
	if err != nil || ttl < 1 || ttl > 1440 {
		saveError("订单有效期必须是 1–1440 分钟的整数")
		return
	}
	st.OrderTTLMinutes = ttl
	minFen, err := ParseAmountToFen(minRaw)
	if err != nil {
		saveError("最小金额无效: " + err.Error())
		return
	}
	st.MinAmount = FenToYuan(minFen)
	if st.DefaultOrderName == "" {
		saveError("请填写默认商品名")
		return
	}
	if len([]rune(st.DefaultOrderName)) > 60 {
		saveError("默认商品名不能超过 60 个字符")
		return
	}
	if err := ad.app.store.SaveSettings(ctx, st); err != nil {
		saveError("保存设置失败: " + err.Error())
		return
	}
	if newRSAKey != "" {
		if err := ad.app.store.SetSetting(ctx, platformRSAPrivateKeySetting, newRSAKey); err != nil {
			saveError("保存平台 RSA 私钥失败: " + err.Error())
			return
		}
	}
	log.Printf("[admin] 更新系统设置 by=%s", sessionFrom(r).Username)
	ad.redirectMsg(w, r, "/admin/settings", "系统设置已保存", "")
}
