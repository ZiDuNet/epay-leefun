package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var amountPattern = regexp.MustCompile(`^\d{1,9}(\.\d{1,2})?$`)

// ParseAmountToFen 严格解析元金额，最多两位小数，避免浮点误差和静默截断。
func ParseAmountToFen(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("金额不能为空")
	}
	if !amountPattern.MatchString(s) {
		return 0, fmt.Errorf("金额格式不正确: %s（最多两位小数）", raw)
	}
	parts := strings.SplitN(s, ".", 2)
	yuan, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("金额格式不正确: %s", raw)
	}
	var cent int64
	if len(parts) == 2 {
		frac := parts[1]
		if len(frac) == 1 {
			frac += "0"
		}
		cent, err = strconv.ParseInt(frac, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("金额格式不正确: %s", raw)
		}
	}
	fen := yuan*100 + cent
	if fen <= 0 {
		return 0, errors.New("金额必须大于 0")
	}
	return fen, nil
}

func FenToYuan(fen int64) string {
	if fen < 0 {
		fen = 0
	}
	return fmt.Sprintf("%d.%02d", fen/100, fen%100)
}

// TruncateRunes 按字符截断，避免切坏 UTF-8。
func TruncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// TruncateUTF8Bytes 按字节上限截断且不切坏 UTF-8 字符。
func TruncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	if cut == 0 {
		return ""
	}
	return s[:cut]
}

// MaskSecret 用于列表页脱敏展示。
func MaskSecret(s string) string {
	if s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= 8 {
		return "********"
	}
	return string(r[:4]) + "••••••••" + string(r[len(r)-4:])
}
