package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

type App struct {
	cfg       *Config
	store     *Store
	tpl       *Templates
	admin     *Admin
	notifier  *Notifier
	limiter   *RateLimiter
	dispatchK keyedMutex
}

func NewApp(cfg *Config, store *Store) (*App, error) {
	tpl, err := NewTemplates(cfg)
	if err != nil {
		return nil, err
	}
	app := &App{
		cfg:     cfg,
		store:   store,
		tpl:     tpl,
		limiter: NewRateLimiter(cfg.RateLimitPerMin),
	}
	app.notifier = NewNotifier(app)
	app.admin = NewAdmin(app)
	return app, nil
}

type BootstrapResult struct {
	AdminUsername           string
	AdminGeneratedPass      string
	AdminSynced             bool
	MerchantPID             string
	MerchantSecret          string
	MerchantGenerated       bool
	MerchantWasSeeded       bool
	PlatformRSAKeyGenerated bool
}

// Bootstrap 首次启动种子数据；ADMIN_PASSWORD 存在时每次启动都以该值为准。
func (a *App) Bootstrap(ctx context.Context) (BootstrapResult, error) {
	var res BootstrapResult
	if a.cfg.BaseURL != "" {
		if err := a.store.SetSettingIfEmpty(ctx, "base_url", a.cfg.BaseURL); err != nil {
			return res, err
		}
	}
	generatedKey, err := a.ensurePlatformRSAKey(ctx)
	if err != nil {
		return res, fmt.Errorf("初始化平台 RSA 密钥失败: %w", err)
	}
	res.PlatformRSAKeyGenerated = generatedKey
	now := time.Now().Unix()
	username := strings.TrimSpace(a.cfg.AdminUsername)
	if username == "" {
		username = "admin"
	}
	res.AdminUsername = username
	count, err := a.store.CountAdmins(ctx)
	if err != nil {
		return res, err
	}
	envPassword := a.cfg.AdminPassword
	if envPassword != "" {
		oldHash, exists, err := a.store.GetAdminHash(ctx, username)
		if err != nil {
			return res, err
		}
		hash, err := HashPassword(envPassword)
		if err != nil {
			return res, err
		}
		if err := a.store.SetAdminPassword(ctx, username, hash, now); err != nil {
			return res, err
		}
		res.AdminSynced = !exists || !VerifyPassword(oldHash, envPassword)
	} else if count == 0 {
		password := RandomHex(8)
		hash, err := HashPassword(password)
		if err != nil {
			return res, err
		}
		if err := a.store.SetAdminPassword(ctx, username, hash, now); err != nil {
			return res, err
		}
		res.AdminGeneratedPass = password
		res.AdminSynced = true
	}

	merchants, err := a.store.ListMerchants(ctx)
	if err != nil {
		return res, err
	}
	if len(merchants) == 0 {
		pid := strings.TrimSpace(a.cfg.BootstrapPID)
		if pid == "" {
			pid = "1000"
		}
		secret := strings.TrimSpace(a.cfg.BootstrapKey)
		res.MerchantGenerated = secret == ""
		if secret == "" {
			secret = RandomHex(16)
		}
		name := strings.TrimSpace(a.cfg.BootstrapName)
		if name == "" {
			name = "默认商户"
		}
		m := Merchant{
			PID: pid, Name: name, Secret: secret, Enabled: true, AllowedTypes: "*",
			CreatedAt: now, UpdatedAt: now,
		}
		if err := a.store.SaveMerchant(ctx, m, true); err != nil {
			return res, fmt.Errorf("初始化默认商户失败: %w", err)
		}
		res.MerchantPID = pid
		res.MerchantSecret = secret
		res.MerchantWasSeeded = true
	}
	return res, nil
}

func (a *App) PublicBase(r *http.Request) string {
	st, err := a.store.GetSettings(context.Background())
	if err == nil && strings.TrimSpace(st.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(st.BaseURL), "/")
	}
	if r == nil {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if xf := firstForwardedValue(r.Header.Get("X-Forwarded-Proto")); xf != "" {
		scheme = xf
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	return scheme + "://" + host + a.cfg.PathPrefix
}

func firstForwardedValue(v string) string {
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimSpace(v)
	if v != "http" && v != "https" {
		return ""
	}
	return v
}

func clientIP(r *http.Request) string {
	if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

// ---------- 单键互斥，避免同一订单并发派单到渠道 ----------

type keyedMutex struct {
	mu    sync.Mutex
	locks map[string]*keyedLock
}

type keyedLock struct {
	mu   sync.Mutex
	refs int
}

func (k *keyedMutex) Lock(key string) func() {
	k.mu.Lock()
	if k.locks == nil {
		k.locks = make(map[string]*keyedLock)
	}
	l := k.locks[key]
	if l == nil {
		l = &keyedLock{}
		k.locks[key] = l
	}
	l.refs++
	k.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		k.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(k.locks, key)
		}
		k.mu.Unlock()
	}
}

// ---------- 限流 ----------

type RateLimiter struct {
	mu       sync.Mutex
	capacity float64
	refill   float64
	buckets  map[string]*rateBucket
}

type rateBucket struct {
	tokens float64
	last   time.Time
}

func NewRateLimiter(perMinute int) *RateLimiter {
	if perMinute <= 0 {
		return &RateLimiter{}
	}
	capN := float64(perMinute)
	return &RateLimiter{
		capacity: capN,
		refill:   capN / 60.0,
		buckets:  make(map[string]*rateBucket),
	}
}

func (l *RateLimiter) Allow(key string, now time.Time) bool {
	if l == nil || l.capacity <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > 5000 {
		for k, b := range l.buckets {
			if now.Sub(b.last) > 10*time.Minute {
				delete(l.buckets, k)
			}
		}
	}
	b := l.buckets[key]
	if b == nil {
		b = &rateBucket{tokens: l.capacity, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.refill
	if b.tokens > l.capacity {
		b.tokens = l.capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (a *App) rateLimit(next http.HandlerFunc) http.HandlerFunc {
	if a.limiter == nil || a.limiter.capacity <= 0 {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.limiter.Allow(clientIP(r), time.Now()) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":-1,"msg":"请求过于频繁，请稍后再试"}`))
			return
		}
		next(w, r)
	}
}

// ---------- HTTP 路由 ----------

func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, a.cfg.Path("/admin"), http.StatusFound)
	})
	mux.HandleFunc("GET /healthz", a.handleHealthz)

	staticFS, err := fs.Sub(webFS, "web/static")
	if err != nil {
		panic("内嵌静态资源缺失: " + err.Error())
	}
	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(staticFS)))
	mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fileServer.ServeHTTP(w, r)
	}))

	// 易支付协议入口
	submit := a.rateLimit(a.handleSubmit)
	mapi := a.rateLimit(a.handleMapi)
	mux.HandleFunc("GET /submit.php", submit)
	mux.HandleFunc("POST /submit.php", submit)
	// go-epay RSA 模式固定提交到 /api/pay/submit；与 submit.php 使用同一套校验与建单逻辑。
	mux.HandleFunc("GET /api/pay/submit", submit)
	mux.HandleFunc("POST /api/pay/submit", submit)
	mux.HandleFunc("GET /mapi.php", mapi)
	mux.HandleFunc("POST /mapi.php", mapi)
	mux.HandleFunc("GET /api.php", a.handleAPI)
	mux.HandleFunc("POST /api.php", a.handleAPI)

	// 收银台与状态轮询
	mux.HandleFunc("GET /pay/{trade}", a.handleCashier)
	mux.HandleFunc("GET /pay/{trade}/status", a.handlePayStatus)
	mux.HandleFunc("GET /pay/{trade}/wx-oauth", a.handleWeChatOAuth)

	// 渠道异步回调与同步返回
	mux.HandleFunc("POST /notify/wechat/{id}", a.handleWechatNotify)
	mux.HandleFunc("POST /notify/alipay/{id}", a.handleAlipayNotify)
	epayNotify := a.handleEpayNotify
	mux.HandleFunc("GET /notify/epay/{id}", epayNotify)
	mux.HandleFunc("POST /notify/epay/{id}", epayNotify)
	mux.HandleFunc("GET /return/alipay/{id}", a.handleProviderReturn)
	mux.HandleFunc("GET /return/epay/{id}", a.handleProviderReturn)

	// 管理后台
	a.admin.Register(mux)

	var handler http.Handler = mux
	if a.cfg.PathPrefix != "" {
		handler = withPrefix(a.cfg.PathPrefix, handler)
	}
	handler = recoverMiddleware(handler)
	handler = a.securityHeaders(handler)
	handler = requestLogger(handler)
	return handler
}

func withPrefix(prefix string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == prefix {
			target := prefix + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		if !strings.HasPrefix(p, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		clone := r.Clone(r.Context())
		clone.URL.Path = strings.TrimPrefix(p, prefix)
		if clone.URL.RawPath != "" {
			clone.URL.RawPath = strings.TrimPrefix(clone.URL.RawPath, prefix)
		}
		next.ServeHTTP(w, clone)
	})
}

func (a *App) isAdminPagePath(path string) bool {
	prefix := a.cfg.PathPrefix
	if prefix != "" {
		if !strings.HasPrefix(path, prefix+"/") {
			return false
		}
		path = strings.TrimPrefix(path, prefix)
	}
	return path == "/admin" || strings.HasPrefix(path, "/admin/")
}

func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		frameAncestors := ""
		if a.isAdminPagePath(r.URL.Path) {
			if st, err := a.store.GetSettings(r.Context()); err == nil {
				frameAncestors = st.AdminFrameAncestors
			}
		}
		if frameAncestors != "" {
			h.Set("Content-Security-Policy", frameAncestorsCSP(frameAncestors))
		} else {
			h.Set("X-Frame-Options", "DENY")
			h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		p := r.URL.Path
		if strings.HasPrefix(p, "/static/") || p == "/healthz" {
			return
		}
		// 只记录路径，不记录查询串，避免 key / 签名进入访问日志。
		log.Printf("%s %s %d %s ip=%s", r.Method, p, status, time.Since(start).Round(time.Millisecond), clientIP(r))
	})
}

func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[panic] %s %s: %v\n%s", r.Method, r.URL.Path, rec, debug.Stack())
				http.Error(w, "服务内部错误", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (a *App) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	channels, _ := a.store.CountEnabledChannels(ctx)
	merchants, _ := a.store.CountEnabledMerchants(ctx)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"service":           "epay-aggregator",
		"version":           Version,
		"time":              time.Now().Unix(),
		"channels_enabled":  channels,
		"merchants_enabled": merchants,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// 让 html/template 的 JS 上下文安全使用。
func jsonToJS(v any) template.JS {
	raw, _ := json.Marshal(v)
	return template.JS(raw)
}
