package main

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// NormalizeFrameAncestors 解析后台 iframe 白名单，输出空格分隔的 CSP frame-ancestors 来源。
// 支持 'self'、完整来源（https://console.example.com）、带端口来源以及通配子域（https://*.example.com）。
// 未带协议的域名按 https:// 处理；返回空字符串表示未允许任何 iframe。
func NormalizeFrameAncestors(raw string) (string, error) {
	raw = strings.ReplaceAll(raw, ",", " ")
	raw = strings.ReplaceAll(raw, "，", " ")
	raw = strings.ReplaceAll(raw, "\n", " ")
	raw = strings.ReplaceAll(raw, "\r", " ")
	fields := strings.Fields(raw)
	out := make([]string, 0, len(fields))
	seen := map[string]bool{}
	allowSelf := false
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		lower := strings.ToLower(field)
		if lower == "'self'" || lower == "self" {
			allowSelf = true
			continue
		}
		if strings.ContainsAny(field, ";\"'") {
			return "", fmt.Errorf("iframe 白名单无效: %s", field)
		}
		if !strings.Contains(field, "://") {
			field = "https://" + field
		}
		u, err := url.Parse(field)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return "", fmt.Errorf("iframe 白名单来源无效: %s", field)
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return "", fmt.Errorf("iframe 白名单只填写来源，不要包含路径或参数: %s", field)
		}
		host, err := normalizeDomainPattern(u.Hostname())
		if err != nil {
			return "", fmt.Errorf("iframe 白名单来源无效: %s", field)
		}
		source := u.Scheme + "://" + host
		if port := u.Port(); port != "" {
			source += ":" + port
		}
		if !seen[source] {
			seen[source] = true
			out = append(out, source)
		}
	}
	if len(out) > 20 {
		return "", errors.New("iframe 白名单最多配置 20 个来源")
	}
	if allowSelf {
		out = append([]string{"'self'"}, out...)
	}
	return strings.Join(out, " "), nil
}

func frameAncestorsCSP(configured string) string {
	if strings.TrimSpace(configured) == "" {
		return "frame-ancestors 'none'"
	}
	parts := []string{"'self'"}
	for _, item := range strings.Fields(configured) {
		if item != "'self'" {
			parts = append(parts, item)
		}
	}
	return "frame-ancestors " + strings.Join(parts, " ")
}
