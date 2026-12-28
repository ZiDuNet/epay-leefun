package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultWechatAPIBase  = "https://api.mch.weixin.qq.com"
	defaultAlipayGateway  = "https://openapi.alipay.com/gateway.do"
	maxProviderBodyBytes  = 2 << 20
	providerRequestTimout = 15 * time.Second
)

var providerHTTPClient = &http.Client{Timeout: providerRequestTimout}

type DispatchResult struct {
	Mode            string
	CodeURL         string
	PayURL          string
	UpstreamTradeNo string
	PrepayID        string
	Note            string
}

type QueryResult struct {
	Paid       bool
	Closed     bool
	UpstreamNo string
	AmountFen  int64
}

type NotifyResult struct {
	OutTradeNo string
	UpstreamNo string
	AmountFen  int64
	Paid       bool
}

// validateChannel 在保存渠道时做完整校验，尽量把配置错误拦在后台。
func validateChannel(kind string, cfg ChannelConfig) error {
	switch kind {
	case KindWechat:
		_, err := newWechatClient(cfg)
		return err
	case KindAlipay:
		_, err := newAlipayClient(cfg)
		return err
	case KindEpay:
		return validateUpstreamConfig(cfg)
	default:
		return fmt.Errorf("未知渠道类型: %s", kind)
	}
}

func dispatchToChannel(ctx context.Context, ch Channel, order *Order, subject, baseURL string) (*DispatchResult, error) {
	if strings.TrimSpace(baseURL) == "" {
		return nil, errors.New("未配置对外访问地址，无法生成渠道回调地址")
	}
	switch ch.Kind {
	case KindWechat:
		return dispatchWechat(ctx, ch.Config, order, subject, baseURL)
	case KindAlipay:
		return dispatchAlipay(ctx, ch.Config, order, subject, baseURL)
	case KindEpay:
		return dispatchUpstream(ctx, ch, order, subject, baseURL)
	default:
		return nil, fmt.Errorf("不支持的渠道类型: %s", ch.Kind)
	}
}

func queryFromChannel(ctx context.Context, ch Channel, order *Order) (*QueryResult, error) {
	switch ch.Kind {
	case KindWechat:
		return queryWechat(ctx, ch.Config, order)
	case KindAlipay:
		return queryAlipay(ctx, ch.Config, order)
	case KindEpay:
		return queryUpstream(ctx, ch.Config, order)
	default:
		return nil, fmt.Errorf("不支持的渠道类型: %s", ch.Kind)
	}
}

func closeAtChannel(ctx context.Context, ch Channel, order *Order) error {
	switch ch.Kind {
	case KindWechat:
		return closeWechat(ctx, ch.Config, order)
	case KindAlipay:
		return closeAlipay(ctx, ch.Config, order)
	case KindEpay:
		return nil
	default:
		return fmt.Errorf("不支持的渠道类型: %s", ch.Kind)
	}
}

func readLimited(r io.Reader, max int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("响应体超过大小限制")
	}
	return raw, nil
}

// describeHTTPError 去掉 *url.Error 中的请求 URL，避免上游查询密钥等参数进入日志。
func describeHTTPError(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "请求超时"
		}
		if ue.Err != nil {
			return "网络请求失败: " + ue.Err.Error()
		}
		return "网络请求失败"
	}
	return err.Error()
}

func validateHTTPURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("地址为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("地址格式不正确: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("地址必须以 http:// 或 https:// 开头")
	}
	if u.Host == "" {
		return nil, errors.New("地址缺少域名")
	}
	if u.User != nil {
		return nil, errors.New("地址中不能包含用户名或密码")
	}
	if u.Fragment != "" {
		return nil, errors.New("地址不能包含 # 片段")
	}
	return u, nil
}

func publicURL(base, path string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if path == "" {
		return base
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path
}

func cleanProviderMessage(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return TruncateRunes(s, 300)
}
