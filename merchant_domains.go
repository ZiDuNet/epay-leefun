package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var domainLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeAllowedDomains 解析并校验商户准入域名。
// 支持每行/逗号/空格分隔的 example.com、*.example.com，也接受带 http(s):// 的域名写法。
func NormalizeAllowedDomains(raw string) (string, error) {
	entries := splitDomainEntries(raw)
	if len(entries) == 0 {
		return "", nil
	}
	out := make([]string, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		norm, err := normalizeDomainPattern(entry)
		if err != nil {
			return "", err
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return strings.Join(out, "\n"), nil
}

func splitDomainEntries(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '；' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
}

func ParseAllowedDomains(raw string) []string {
	out := []string{}
	for _, entry := range splitDomainEntries(raw) {
		if norm, err := normalizeDomainPattern(entry); err == nil {
			out = append(out, norm)
		}
	}
	return out
}

func normalizeDomainPattern(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return "", fmt.Errorf("准入域名无效: %s", raw)
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return "", fmt.Errorf("准入域名只填写域名，不要包含路径或参数: %s", raw)
		}
		s = u.Hostname()
	} else {
		if strings.ContainsAny(s, "/?#@") {
			return "", fmt.Errorf("准入域名只填写域名，不要包含路径或参数: %s", raw)
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		s = strings.TrimPrefix(strings.TrimSuffix(s, "["), "]")
	}
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	wildcard := false
	if strings.HasPrefix(s, "*.") {
		wildcard = true
		s = s[2:]
	}
	if s == "" || !validDomainName(s) {
		return "", fmt.Errorf("准入域名无效: %s", raw)
	}
	if wildcard {
		return "*." + s, nil
	}
	return s, nil
}

func validDomainName(host string) bool {
	if len(host) == 0 || len(host) > 253 || strings.Contains(host, "..") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !domainLabelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func normalizeRequestHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "["), "]")
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// AllowsHost 判断主机名是否命中商户准入域名。准入列表为空表示不限制。
func (m Merchant) AllowsHost(host string) bool {
	allowed := ParseAllowedDomains(m.AllowedDomains)
	if len(allowed) == 0 {
		return true
	}
	host = normalizeRequestHost(host)
	if host == "" {
		return false
	}
	for _, pattern := range allowed {
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[2:]
			if len(host) > len(suffix)+1 && strings.HasSuffix(host, "."+suffix) {
				return true
			}
			continue
		}
		if host == pattern {
			return true
		}
	}
	return false
}

func validateMerchantRequestDomain(m *Merchant, r *http.Request, params map[string]string) error {
	if m == nil || strings.TrimSpace(m.AllowedDomains) == "" {
		return nil
	}
	for _, source := range []struct {
		name string
		raw  string
	}{
		{"Origin", r.Header.Get("Origin")},
		{"Referer", r.Header.Get("Referer")},
	} {
		raw := strings.TrimSpace(source.raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || !m.AllowsHost(u.Hostname()) {
			return fmt.Errorf("请求来源域名不在商户准入域名内（%s）", source.name)
		}
	}
	for _, key := range []string{"notify_url", "return_url"} {
		raw := strings.TrimSpace(params[key])
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return errors.New(key + " 地址无效")
		}
		if !m.AllowsHost(u.Hostname()) {
			return fmt.Errorf("%s 域名不在商户准入域名内", key)
		}
	}
	return nil
}
