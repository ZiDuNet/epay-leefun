package main

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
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

var namePlaceholderPattern = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

func expandNameTemplate(tpl string, vars map[string]string) string {
	out := namePlaceholderPattern.ReplaceAllStringFunc(tpl, func(token string) string {
		key := token[1 : len(token)-1]
		if v, ok := vars[key]; ok {
			return v
		}
		return token
	})
	return strings.TrimSpace(out)
}

// matchAndExpandRule 在匹配规则的同时提取模板占位符变量。
// 非正则规则：{matched} 为命中文本，{rest} 为命中位置之后的剩余文本。
// 正则规则：{0} 为完整命中，{1}..{9} 为捕获分组；同样提供 {matched} 与 {rest}。
func matchAndExpandRule(rule NameRule, original, tradeNo, money string) (string, bool) {
	source := strings.TrimSpace(rule.Source)
	vars := map[string]string{
		"name": original, "trade_no": tradeNo, "money": money,
	}
	switch rule.MatchType {
	case "exact":
		if source == "*" {
			vars["matched"], vars["rest"] = original, ""
			vars["0"] = original
		} else if !strings.EqualFold(strings.TrimSpace(original), source) {
			return "", false
		} else {
			vars["matched"], vars["rest"] = original, ""
			vars["0"] = original
		}
	case "regex":
		re, err := compileRuleRegex(source)
		if err != nil {
			return "", false
		}
		loc := re.FindStringSubmatchIndex(original)
		if loc == nil {
			return "", false
		}
		for i := 0; i < len(loc)/2; i++ {
			if loc[2*i] >= 0 && loc[2*i+1] >= 0 {
				vars[strconv.Itoa(i)] = original[loc[2*i]:loc[2*i+1]]
			}
		}
		vars["matched"] = original[loc[0]:loc[1]]
		vars["rest"] = original[loc[1]:]
	default: // contains
		if source == "*" {
			vars["matched"], vars["rest"] = original, ""
			vars["0"] = original
		} else {
			re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(source))
			if err != nil {
				return "", false
			}
			loc := re.FindStringIndex(original)
			if loc == nil {
				return "", false
			}
			vars["matched"] = original[loc[0]:loc[1]]
			vars["rest"] = original[loc[1]:]
			vars["0"] = vars["matched"]
		}
	}
	return expandNameTemplate(rule.Target, vars), true
}

// ResolveProductName 按优先级依次匹配已启用的映射规则，返回提交给渠道的商品名。
// 函数内部按 priority ASC, id ASC 排序副本，不依赖调用方传入顺序。
// merchantPID 必填：规则必须归属当前下单商户，不再使用全局规则。
func ResolveProductName(rules []NameRule, merchantPID, original, channelKind, channelID, tradeNo, money, fallback string) NameResolveResult {
	original = strings.TrimSpace(original)
	merchantPID = strings.TrimSpace(merchantPID)
	ordered := append([]NameRule(nil), rules...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Priority != ordered[j].Priority {
			return ordered[i].Priority < ordered[j].Priority
		}
		return ordered[i].ID < ordered[j].ID
	})
	for i := range ordered {
		rule := &ordered[i]
		if !rule.Enabled || merchantPID == "" || strings.TrimSpace(rule.MerchantPID) != merchantPID {
			continue
		}
		if !scopeMatches(rule.Scope, channelKind, channelID) {
			continue
		}
		name, matched := matchAndExpandRule(*rule, original, tradeNo, money)
		if !matched {
			continue
		}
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
