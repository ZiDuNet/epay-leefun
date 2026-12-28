package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	defaultWechatMPAPIBase = "https://api.weixin.qq.com"
	defaultWechatOAuthURL  = "https://open.weixin.qq.com/connect/oauth2/authorize"
)

func wechatMPAPIBase(cfg ChannelConfig) string {
	if v := strings.TrimRight(strings.TrimSpace(cfg.MPAPIBase), "/"); v != "" {
		return v
	}
	return defaultWechatMPAPIBase
}

func wechatOAuthEndpoint(cfg ChannelConfig) string {
	if v := strings.TrimSpace(cfg.MPOAuthURL); v != "" {
		return v
	}
	return defaultWechatOAuthURL
}

// buildWechatOAuthURL 生成公众号 snsapi_base 静默授权地址，用于在微信内浏览器获取 openid。
func buildWechatOAuthURL(cfg ChannelConfig, baseURL, tradeNo, channelID string) (string, error) {
	cfg, err := normalizedWechatOAuthConfig(cfg)
	if err != nil {
		return "", err
	}
	redirectURI := publicURL(baseURL, "/pay/"+tradeNo+"/wx-oauth")
	q := url.Values{}
	q.Set("appid", cfg.AppID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "snsapi_base")
	q.Set("state", tradeNo+"."+channelID)
	return wechatOAuthEndpoint(cfg) + "?" + q.Encode() + "#wechat_redirect", nil
}

func normalizedWechatOAuthConfig(cfg ChannelConfig) (ChannelConfig, error) {
	cfg.AppID = strings.TrimSpace(cfg.AppID)
	cfg.MPSecret = strings.TrimSpace(cfg.MPSecret)
	cfg.MPAPIBase = strings.TrimRight(strings.TrimSpace(cfg.MPAPIBase), "/")
	cfg.MPOAuthURL = strings.TrimSpace(cfg.MPOAuthURL)
	if cfg.AppID == "" {
		return cfg, errors.New("微信公众号 OAuth 缺少 AppID")
	}
	if cfg.MPSecret == "" {
		return cfg, errors.New("微信公众号 OAuth 缺少 AppSecret")
	}
	return cfg, nil
}

// exchangeWechatOAuthCode 使用授权码换取 openid。
func exchangeWechatOAuthCode(ctx context.Context, cfg ChannelConfig, code string) (string, error) {
	cfg, err := normalizedWechatOAuthConfig(cfg)
	if err != nil {
		return "", err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return "", errors.New("微信 OAuth 授权码为空")
	}
	q := url.Values{}
	q.Set("appid", cfg.AppID)
	q.Set("secret", cfg.MPSecret)
	q.Set("code", code)
	q.Set("grant_type", "authorization_code")
	target := wechatMPAPIBase(cfg) + "/sns/oauth2/access_token?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", errors.New("构造微信 OAuth 请求失败")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := providerHTTPClient.Do(req)
	if err != nil {
		// 查询串中包含 AppSecret，不能把原始 *url.Error 写入日志或错误信息。
		return "", errors.New("微信 OAuth 请求失败: " + describeHTTPError(err))
	}
	defer resp.Body.Close()
	raw, err := readLimited(resp.Body, 1<<20)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("微信 OAuth 接口 HTTP %d", resp.StatusCode)
	}
	var out struct {
		OpenID  string `json:"openid"`
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("微信 OAuth 响应解析失败: %w", err)
	}
	if out.ErrCode != 0 {
		return "", fmt.Errorf("微信 OAuth 失败 [%d] %s", out.ErrCode, cleanProviderMessage(out.ErrMsg))
	}
	if strings.TrimSpace(out.OpenID) == "" {
		return "", errors.New("微信 OAuth 未返回 openid")
	}
	return strings.TrimSpace(out.OpenID), nil
}

// oauthChannelForWeChat 仅当优先级最高的可用渠道本身就是已配置公众号 AppSecret 的微信直连渠道时返回它。
// 这样 OAuth 流程与实际派单顺序一致，不会在优先走其他渠道时产生多余的微信授权跳转。
func (a *App) oauthChannelForWeChat(ctx context.Context) (*Channel, error) {
	channels, err := a.channelsForType(ctx, "wxpay")
	if err != nil {
		return nil, err
	}
	if len(channels) == 0 {
		return nil, ErrNotFound
	}
	ch := channels[0]
	if ch.Kind == KindWechat && strings.TrimSpace(ch.Config.MPSecret) != "" {
		return &ch, nil
	}
	return nil, ErrNotFound
}
