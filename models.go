package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	StatusPending = "pending"
	StatusPaid    = "paid"
	StatusClosed  = "closed"

	KindWechat = "wechat"
	KindAlipay = "alipay"
	KindEpay   = "epay"

	ModeQRCode   = "qrcode"
	ModeImage    = "image"
	ModeRedirect = "redirect"
	ModePage     = "page"
	ModeH5       = "h5"
	ModeWap      = "wap"
	ModeJSAPI    = "jsapi"
)

type Settings struct {
	SiteName         string
	BaseURL          string
	OrderTTLMinutes  int
	AutoClose        bool
	MinAmount        string
	DefaultOrderName string
	// AdminFrameAncestors 为后台 iframe 允许的父页面来源列表（CSP frame-ancestors 语法，空格分隔）；为空则禁止 iframe。
	AdminFrameAncestors string
	// PlatformRSAPrivateKey 为平台 RSA 私钥（PEM）；用于给 RSA 商户签名回调/同步返回/查询响应。仅内部使用，不回显。
	PlatformRSAPrivateKey string
}

type Merchant struct {
	PID            string
	Name           string
	Secret         string
	SignType       string
	RSAPublicKey   string
	RSAPrivateKey  string
	AllowedDomains string
	Enabled        bool
	AllowedTypes   string
	CreatedAt      int64
	UpdatedAt      int64
}

// EffectiveSignType 返回 md5 或 rsa；旧数据默认 md5。
func (m Merchant) EffectiveSignType() string {
	if strings.EqualFold(strings.TrimSpace(m.SignType), "rsa") {
		return "rsa"
	}
	return "md5"
}

func (m Merchant) IsRSA() bool {
	return m.EffectiveSignType() == "rsa"
}

// AllowedTypeList 返回 nil 表示不限制（"*"）。
func (m Merchant) AllowedTypeList() []string {
	return splitTypeList(m.AllowedTypes)
}

func (m Merchant) AllowsType(payType string) bool {
	list := m.AllowedTypeList()
	if len(list) == 0 {
		return true
	}
	for _, t := range list {
		if t == "*" || t == payType {
			return true
		}
	}
	return false
}

// ChannelConfig 保存三类渠道的全部可选配置，按渠道类型取用。
type ChannelConfig struct {
	// 微信支付 V3 / 支付宝公共字段
	AppID             string `json:"app_id,omitempty"`
	PrivateKey        string `json:"private_key,omitempty"`
	PlatformPublicKey string `json:"platform_public_key,omitempty"`

	// 微信支付 V3
	MchID          string `json:"mch_id,omitempty"`
	SerialNo       string `json:"serial_no,omitempty"`
	APIv3Key       string `json:"api_v3_key,omitempty"`
	PlatformSerial string `json:"platform_serial,omitempty"`
	WechatAPIBase  string `json:"wechat_api_base,omitempty"`
	// 微信公众号（用于微信内 OAuth + JSAPI 支付）；MPAPIBase / MPOAuthURL 默认官方地址，仅供测试或代理覆盖。
	MPSecret   string `json:"mp_secret,omitempty"`
	MPAPIBase  string `json:"mp_api_base,omitempty"`
	MPOAuthURL string `json:"mp_oauth_url,omitempty"`

	// 支付宝
	AlipayGateway string `json:"alipay_gateway,omitempty"`
	AlipayMode    string `json:"alipay_mode,omitempty"`

	// 三方易支付
	GatewayURL string `json:"gateway_url,omitempty"`
	PID        string `json:"pid,omitempty"`
	Key        string `json:"key,omitempty"`
}

type Channel struct {
	ID        string
	Name      string
	Code      string
	Kind      string
	Enabled   bool
	Priority  int
	PayTypes  string
	Config    ChannelConfig
	CreatedAt int64
	UpdatedAt int64
}

func (c Channel) KindText() string {
	switch c.Kind {
	case KindWechat:
		return "微信支付直连"
	case KindAlipay:
		return "支付宝直连"
	case KindEpay:
		return "三方易支付"
	default:
		return c.Kind
	}
}

func (c Channel) SupportsType(payType string) bool {
	_, ok := c.upstreamTypeFor(payType)
	return ok
}

func (c Channel) upstreamTypeFor(payType string) (string, bool) {
	payType = strings.ToLower(strings.TrimSpace(payType))
	if payType == "" {
		return "", false
	}
	switch c.Kind {
	case KindWechat:
		return payType, payType == "wxpay"
	case KindAlipay:
		return payType, payType == "alipay"
	}
	types := splitTypeList(c.PayTypes)
	matches := func(t string) bool {
		for _, item := range types {
			if item == "*" || item == t {
				return true
			}
		}
		return false
	}
	if code := strings.ToLower(strings.TrimSpace(c.Code)); code != "" {
		// 配置了渠道编码后，本渠道只接受「渠道编码-支付方式」形式，
		// 裸 wxpay / alipay 留给直连渠道或未配置编码的旧渠道。
		prefix := code + "-"
		if strings.HasPrefix(payType, prefix) {
			base := strings.TrimPrefix(payType, prefix)
			if base != "" && matches(base) {
				return base, true
			}
		}
		return "", false
	}
	if matches(payType) {
		return payType, true
	}
	return "", false
}

// UpstreamPayType 返回传给三方易支付上游的 type 参数（去掉渠道编码前缀）。
func (c Channel) UpstreamPayType(payType string) string {
	if base, ok := c.upstreamTypeFor(payType); ok {
		return base
	}
	return payType
}

func (c Channel) PayTypesDisplay() string {
	switch c.Kind {
	case KindWechat:
		return "wxpay"
	case KindAlipay:
		return "alipay"
	}
	if strings.TrimSpace(c.PayTypes) == "" {
		return "—"
	}
	if c.Kind == KindEpay {
		if code := strings.ToLower(strings.TrimSpace(c.Code)); code != "" {
			items := splitTypeList(c.PayTypes)
			out := make([]string, 0, len(items))
			for _, item := range items {
				if item == "*" {
					out = append(out, code+"-*")
				} else {
					out = append(out, code+"-"+item)
				}
			}
			return strings.Join(out, ", ")
		}
	}
	return strings.ReplaceAll(c.PayTypes, ",", ", ")
}

type NameRule struct {
	ID          int64
	MerchantPID string
	Label       string
	Source      string
	MatchType   string
	Target      string
	Scope       string
	Priority    int
	Enabled     bool
	CreatedAt   int64
	UpdatedAt   int64
}

type Order struct {
	TradeNo          string
	OutTradeNo       string
	PID              string
	Type             string
	Name             string
	AmountFen        int64
	Status           string
	ChannelID        string
	ChannelName      string
	ChannelKind      string
	ChannelNameUsed  string
	Mode             string
	CodeURL          string
	PayURL           string
	UpstreamTradeNo  string
	NotifyURL        string
	ReturnURL        string
	ClientIP         string
	Device           string
	PayScene         string
	OpenID           string
	PrepayID         string
	Source           string
	PaidBy           string
	LastError        string
	Late             bool
	NotifyTries      int
	NotifyOK         bool
	NotifyErr        string
	NotifyAt         int64
	NextNotifyAt     int64
	NotifyLockedTill int64
	LastQueryAt      int64
	CreatedAt        int64
	ExpireAt         int64
	PaidAt           int64
	ClosedAt         int64
	UpdatedAt        int64
}

func (o Order) Money() string {
	return FenToYuan(o.AmountFen)
}

func (o Order) StatusText() string {
	switch o.Status {
	case StatusPending:
		if o.Late {
			return "超时补付"
		}
		return "待支付"
	case StatusPaid:
		if o.Late {
			return "超时补付"
		}
		return "已支付"
	case StatusClosed:
		return "已关闭"
	default:
		return o.Status
	}
}

func (o Order) StatusClass() string {
	if o.Status == StatusPaid && o.Late {
		return "violet"
	}
	switch o.Status {
	case StatusPaid:
		return "green"
	case StatusPending:
		return "amber"
	default:
		return "gray"
	}
}

func (o Order) TypeText() string {
	return PayTypeText(o.Type)
}

func (o Order) TypeClass() string {
	switch o.Type {
	case "wxpay":
		return "wx"
	case "alipay":
		return "ali"
	default:
		return "gray"
	}
}

func (o Order) NotifyText() string {
	if o.Status != StatusPaid {
		return "—"
	}
	if strings.TrimSpace(o.NotifyURL) == "" {
		return "无需回调"
	}
	if o.NotifyOK {
		return "已回调"
	}
	if o.NotifyTries > 0 {
		return fmt.Sprintf("失败 %d 次", o.NotifyTries)
	}
	return "待回调"
}

func (o Order) NotifyClass() string {
	if o.Status != StatusPaid {
		return "gray"
	}
	if strings.TrimSpace(o.NotifyURL) == "" {
		return "gray"
	}
	if o.NotifyOK {
		return "green"
	}
	if o.NotifyTries > 0 {
		return "red"
	}
	return "amber"
}

func (o Order) ModeText() string {
	switch o.Mode {
	case ModeQRCode:
		return "扫码支付"
	case ModeImage:
		return "二维码图片"
	case ModeRedirect:
		return "跳转收银台"
	case ModePage:
		return "网页支付"
	case ModeH5:
		return "微信 H5 支付"
	case ModeWap:
		return "支付宝手机网站支付"
	case ModeJSAPI:
		return "微信内 JSAPI 支付"
	default:
		return "—"
	}
}

func (o Order) SceneText() string {
	if strings.TrimSpace(o.PayScene) == "" {
		return "—"
	}
	return SceneLabel(o.PayScene)
}

type OrderEvent struct {
	ID        int64
	TradeNo   string
	Kind      string
	Message   string
	Detail    string
	CreatedAt int64
}

func PayTypeText(payType string) string {
	switch payType {
	case "wxpay":
		return "微信支付"
	case "alipay":
		return "支付宝"
	case "qqpay":
		return "QQ 钱包"
	default:
		if payType == "" {
			return "—"
		}
		if i := strings.LastIndex(payType, "-"); i >= 0 && i+1 < len(payType) {
			switch payType[i+1:] {
			case "wxpay":
				return "微信支付"
			case "alipay":
				return "支付宝"
			case "qqpay":
				return "QQ 钱包"
			}
		}
		return payType
	}
}

// PayTheme 返回收银台使用的支付品牌主题：wechat / alipay / qqpay / default。
func PayTheme(payType string) string {
	switch PayTypeBase(payType) {
	case "wxpay":
		return "wechat"
	case "alipay":
		return "alipay"
	case "qqpay":
		return "qqpay"
	default:
		return "default"
	}
}

// PayTypeBase 去掉渠道编码前缀后的基础支付方式，例如 yiyun-alipay -> alipay。
func PayTypeBase(payType string) string {
	t := strings.ToLower(strings.TrimSpace(payType))
	switch t {
	case "wechat", "wx", "weixin":
		return "wxpay"
	case "ali":
		return "alipay"
	case "wxpay", "alipay", "qqpay":
		return t
	}
	if i := strings.LastIndex(t, "-"); i >= 0 && i+1 < len(t) {
		return t[i+1:]
	}
	return t
}

func KindText(kind string) string {
	switch kind {
	case KindWechat:
		return "微信支付直连"
	case KindAlipay:
		return "支付宝直连"
	case KindEpay:
		return "三方易支付"
	default:
		return kind
	}
}

var payTypePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// NormalizePayType 归一常见别名并校验格式。
func NormalizePayType(raw string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(raw))
	switch t {
	case "wechat", "wx", "weixin", "wxpay":
		return "wxpay", nil
	case "ali", "alipay":
		return "alipay", nil
	}
	if t == "" {
		return "", errors.New("缺少支付方式 type")
	}
	if !payTypePattern.MatchString(t) {
		return "", fmt.Errorf("不支持的支付方式: %s", raw)
	}
	return t, nil
}

// NormalizeTypeList 把逗号分隔的支付方式清整为小写、无空格、去重、按字典序排列。
// allowStar 为真时 " * " 表示支持全部方式。
func NormalizeTypeList(raw string, allowStar bool) (string, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := map[string]bool{}
	var out []string
	for _, part := range parts {
		t := strings.ToLower(strings.TrimSpace(part))
		if t == "" {
			continue
		}
		if t == "wechat" || t == "wx" || t == "weixin" {
			t = "wxpay"
		}
		if t == "ali" {
			t = "alipay"
		}
		if t == "*" {
			if !allowStar {
				return "", errors.New("此处不支持通配符 *")
			}
			return "*", nil
		}
		if !payTypePattern.MatchString(t) {
			return "", fmt.Errorf("支付方式格式不合法: %s", part)
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return "", errors.New("至少填写一个支付方式")
	}
	sort.Strings(out)
	return strings.Join(out, ","), nil
}

func splitTypeList(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (c ChannelConfig) JSON() (string, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func ParseChannelConfig(raw string) (ChannelConfig, error) {
	var cfg ChannelConfig
	if strings.TrimSpace(raw) == "" {
		return cfg, nil
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("渠道配置损坏: %w", err)
	}
	return cfg, nil
}

func ChannelKindValid(kind string) bool {
	return kind == KindWechat || kind == KindAlipay || kind == KindEpay
}

// ValidRuleScope 校验商品名映射的作用范围。
func ValidRuleScope(scope string) bool {
	switch scope {
	case "all", KindWechat, KindAlipay, KindEpay:
		return true
	}
	if strings.HasPrefix(scope, "channel:") && len(scope) > len("channel:") {
		return true
	}
	return false
}
