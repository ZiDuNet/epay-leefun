package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type NameResolveResult struct {
	Name string
	Rule *NameRule
}

func scopeMatches(scope, channelKind, channelID string) bool {
	if scope == "all" {
		return true
	}
	if strings.HasPrefix(scope, "channel:") {
		return channelID != "" && scope == "channel:"+channelID
	}
	return channelKind != "" && scope == channelKind
}

func compileRuleRegex(source string) (*regexp.Regexp, error) {
	re, err := regexp.Compile("(?i)" + source)
	if err != nil {
		return nil, fmt.Errorf("正则表达式不合法: %w", err)
	}
	return re, nil
}

func ruleMatches(rule NameRule, original string) bool {
	source := strings.TrimSpace(rule.Source)
	switch rule.MatchType {
	case "exact":
		if source == "*" {
			return true
		}
		return strings.EqualFold(strings.TrimSpace(original), source)
	case "regex":
		re, err := compileRuleRegex(source)
		if err != nil {
			return false
		}
		return re.MatchString(original)
	default: // contains
		if source == "*" {
			return true
		}
		return strings.Contains(strings.ToLower(original), strings.ToLower(source))
	}
}

func applyNameTemplate(tpl, original, tradeNo, money string) string {
	out := tpl
	out = strings.ReplaceAll(out, "{name}", original)
	out = strings.ReplaceAll(out, "{trade_no}", tradeNo)
	out = strings.ReplaceAll(out, "{money}", money)
	return strings.TrimSpace(out)
}

// ResolveProductName 按优先级依次匹配已启用的映射规则，返回提交给渠道的商品名。
// 函数内部按 priority ASC, id ASC 排序副本，不依赖调用方传入顺序。
func ResolveProductName(rules []NameRule, original, channelKind, channelID, tradeNo, money, fallback string) NameResolveResult {
	original = strings.TrimSpace(original)
	ordered := append([]NameRule(nil), rules...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Priority != ordered[j].Priority {
			return ordered[i].Priority < ordered[j].Priority
		}
		return ordered[i].ID < ordered[j].ID
	})
	for i := range ordered {
		rule := &ordered[i]
		if !rule.Enabled || !scopeMatches(rule.Scope, channelKind, channelID) {
			continue
		}
		if !ruleMatches(*rule, original) {
			continue
		}
		name := applyNameTemplate(rule.Target, original, tradeNo, money)
		if name == "" {
			continue
		}
		return NameResolveResult{Name: TruncateRunes(name, 80), Rule: rule}
	}
	name := original
	if name == "" {
		name = strings.TrimSpace(fallback)
	}
	if name == "" {
		name = "商品订单"
	}
	return NameResolveResult{Name: TruncateRunes(name, 80)}
}

// ChannelSubject 按渠道对商品名的长度限制做最终裁剪。
func ChannelSubject(kind, name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "商品订单"
	}
	var out string
	switch kind {
	case KindWechat:
		// 微信商品描述上限 127 字节，留出安全余量。
		out = TruncateUTF8Bytes(name, 120)
	case KindAlipay:
		out = TruncateRunes(name, 200)
	default:
		out = TruncateRunes(name, 60)
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return "商品订单"
	}
	return out
}
