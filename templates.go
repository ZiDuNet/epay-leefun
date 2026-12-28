package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"time"
)

//go:embed web/templates/*.html web/static/*
var webFS embed.FS

var layoutPages = []string{
	"dashboard", "orders", "order_detail", "channels", "channel_form",
	"merchants", "merchant_form", "rules", "rule_form", "settings",
}

type Templates struct {
	cfg     *Config
	pages   map[string]*template.Template
	login   *template.Template
	cashier *template.Template
	errPage *template.Template
}

type ErrorPageData struct {
	SiteName  string
	Code      int
	Title     string
	Message   string
	BackHref  string
	BackLabel string
	Year      int
}

func NewTemplates(cfg *Config) (*Templates, error) {
	// 静态资源带内容哈希查询参数，二进制升级后浏览器不会继续使用旧的 CSS / JS。
	assetVersions := map[string]string{}
	if entries, err := fs.Glob(webFS, "web/static/*"); err == nil {
		for _, entry := range entries {
			data, readErr := fs.ReadFile(webFS, entry)
			if readErr != nil {
				continue
			}
			sum := sha256.Sum256(data)
			assetVersions[strings.TrimPrefix(entry, "web/static/")] = hex.EncodeToString(sum[:6])
		}
	}
	assetURL := func(name string) string {
		clean := strings.TrimLeft(name, "/")
		base := cfg.Path("/static/" + clean)
		if v, ok := assetVersions[clean]; ok && v != "" {
			return base + "?v=" + v
		}
		return base
	}
	funcs := template.FuncMap{
		"path":       cfg.Path,
		"asset":      assetURL,
		"fmtTime":    formatUnixTime,
		"fmtDate":    func(ts int64) string { return formatUnixWithLayout(ts, "2006-01-02") },
		"money":      FenToYuan,
		"kindText":   KindText,
		"typeText":   PayTypeText,
		"maskSecret": MaskSecret,
		"eventLabel": eventKindLabel,
		"percentOf": func(part, whole int) string {
			if whole <= 0 {
				return "0"
			}
			return fmt.Sprintf("%.2f", float64(part)/float64(whole)*100)
		},
		"year": func() int { return time.Now().Year() },
	}
	t := &Templates{cfg: cfg, pages: make(map[string]*template.Template)}
	for _, page := range layoutPages {
		tpl, err := template.New("layout").Funcs(funcs).ParseFS(webFS,
			"web/templates/layout.html", "web/templates/"+page+".html")
		if err != nil {
			return nil, fmt.Errorf("解析后台模板 %s 失败: %w", page, err)
		}
		t.pages[page] = tpl
	}
	var err error
	if t.login, err = template.New("login").Funcs(funcs).ParseFS(webFS, "web/templates/login.html"); err != nil {
		return nil, fmt.Errorf("解析登录模板失败: %w", err)
	}
	if t.cashier, err = template.New("cashier").Funcs(funcs).ParseFS(webFS, "web/templates/cashier.html"); err != nil {
		return nil, fmt.Errorf("解析收银台模板失败: %w", err)
	}
	if t.errPage, err = template.New("error").Funcs(funcs).ParseFS(webFS, "web/templates/error.html"); err != nil {
		return nil, fmt.Errorf("解析错误页模板失败: %w", err)
	}
	return t, nil
}

func eventKindLabel(kind string) string {
	switch kind {
	case "created":
		return "创建订单"
	case "dispatch_success":
		return "派单成功"
	case "dispatch_failed":
		return "派单失败"
	case "paid":
		return "支付成功"
	case "closed":
		return "关闭订单"
	case "notify_ok":
		return "回调成功"
	case "notify_failed":
		return "回调失败"
	case "notify_manual":
		return "手动重发回调"
	case "provider_close_failed":
		return "渠道关单失败"
	case "callback_ignored":
		return "忽略回调"
	case "reconcile_paid":
		return "查单补记"
	case "reconcile_mismatch":
		return "查单金额异常"
	default:
		return kind
	}
}

func formatUnixTime(ts int64) string {
	if ts <= 0 {
		return "—"
	}
	return formatUnixWithLayout(ts, "2006-01-02 15:04:05")
}

func formatUnixWithLayout(ts int64, layout string) string {
	if ts <= 0 {
		return "—"
	}
	return time.Unix(ts, 0).Format(layout)
}

func (t *Templates) render(w http.ResponseWriter, status int, tpl *template.Template, name string, data any) {
	var buf bytes.Buffer
	if err := tpl.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("[template] 渲染 %s 失败: %v", name, err)
		http.Error(w, "页面渲染失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (t *Templates) RenderPage(w http.ResponseWriter, status int, page string, data any) {
	tpl, ok := t.pages[page]
	if !ok {
		http.Error(w, "页面不存在", http.StatusNotFound)
		return
	}
	t.render(w, status, tpl, "layout", data)
}

func (t *Templates) RenderLogin(w http.ResponseWriter, status int, data any) {
	t.render(w, status, t.login, "login", data)
}

func (t *Templates) RenderCashier(w http.ResponseWriter, status int, data any) {
	t.render(w, status, t.cashier, "cashier", data)
}

func (t *Templates) RenderError(w http.ResponseWriter, status int, title, message, backHref, backLabel string) {
	data := ErrorPageData{
		SiteName: "EPay 聚合支付", Code: status, Title: title, Message: message,
		BackHref: backHref, BackLabel: backLabel, Year: time.Now().Year(),
	}
	t.render(w, status, t.errPage, "error", data)
}
