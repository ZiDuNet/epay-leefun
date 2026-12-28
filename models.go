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
}

type Merchant struct {
	PID          string
	Name         string
	Secret       string
	Enabled      bool
	AllowedTypes string
	CreatedAt    int64
	UpdatedAt    int64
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
	switch c.Kind {
	case KindWechat:
		return payType == "wxpay"
	case KindAlipay:
		return payType == "alipay"
	default:
		for _, t := range splitTypeList(c.PayTypes) {
			if t == "*" || t == payType {
				return true
			}
		}
		return false
	}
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
	return strings.ReplaceAll(c.PayTypes, ",", ", ")
}

type NameRule struct {
	ID        int64
	Label     string
	Source    string
	MatchType string
	Target    string
	Scope     string
	Priority  int
	Enabled   bool
	CreatedAt int64
	UpdatedAt int64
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
		return payType
	}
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

var payTypePattern = regexp.MustCompile(`^[a-z0-9_]{1,20}$`)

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
