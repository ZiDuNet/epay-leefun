package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var cstZone = time.FixedZone("CST", 8*3600)

type wechatClient struct {
	cfg     ChannelConfig
	privKey *rsa.PrivateKey
	platKey *rsa.PublicKey
	apiBase string
}

func newWechatClient(cfg ChannelConfig) (*wechatClient, error) {
	cfg.AppID = strings.TrimSpace(cfg.AppID)
	cfg.MchID = strings.TrimSpace(cfg.MchID)
	cfg.SerialNo = strings.TrimSpace(cfg.SerialNo)
	cfg.PrivateKey = strings.TrimSpace(cfg.PrivateKey)
	cfg.APIv3Key = strings.TrimSpace(cfg.APIv3Key)
	cfg.PlatformPublicKey = strings.TrimSpace(cfg.PlatformPublicKey)
	cfg.PlatformSerial = strings.TrimSpace(cfg.PlatformSerial)
	cfg.WechatAPIBase = strings.TrimRight(strings.TrimSpace(cfg.WechatAPIBase), "/")
	cfg.MPSecret = strings.TrimSpace(cfg.MPSecret)
	cfg.MPAPIBase = strings.TrimRight(strings.TrimSpace(cfg.MPAPIBase), "/")
	cfg.MPOAuthURL = strings.TrimSpace(cfg.MPOAuthURL)

	if cfg.AppID == "" {
		return nil, errors.New("微信支付缺少 AppID")
	}
	if cfg.MchID == "" {
		return nil, errors.New("微信支付缺少商户号 mchid")
	}
	if cfg.SerialNo == "" {
		return nil, errors.New("微信支付缺少商户 API 证书序列号")
	}
	if len(cfg.APIv3Key) != 32 {
		return nil, fmt.Errorf("微信支付 APIv3 密钥必须为 32 个字节，当前为 %d", len(cfg.APIv3Key))
	}
	priv, err := ParseRSAPrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("微信支付商户私钥无效: %w", err)
	}
	plat, err := ParseRSAPublicKey(cfg.PlatformPublicKey)
	if err != nil {
		return nil, fmt.Errorf("微信支付平台公钥/平台证书无效: %w", err)
	}
	apiBase := cfg.WechatAPIBase
	if apiBase == "" {
		apiBase = defaultWechatAPIBase
	} else {
		u, err := validateHTTPURL(apiBase)
		if err != nil {
			return nil, fmt.Errorf("微信支付 API 地址无效: %w", err)
		}
		if u.RawQuery != "" {
			return nil, errors.New("微信支付 API 地址不能包含查询参数")
		}
		apiBase = strings.TrimRight(u.String(), "/")
	}
	for name, raw := range map[string]string{"公众号 API 地址": cfg.MPAPIBase, "公众号 OAuth 地址": cfg.MPOAuthURL} {
		if raw == "" {
			continue
		}
		u, err := validateHTTPURL(raw)
		if err != nil {
			return nil, fmt.Errorf("%s无效: %w", name, err)
		}
		if u.RawQuery != "" {
			return nil, fmt.Errorf("%s不能包含查询参数", name)
		}
	}
	return &wechatClient{cfg: cfg, privKey: priv, platKey: plat, apiBase: apiBase}, nil
}

func (c *wechatClient) authorization(method, path, body string) (string, error) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := strings.ToUpper(RandomHex(16))
	message := method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + body + "\n"
	sig, err := RSASignSHA256Base64(c.privKey, message)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`WECHATPAY2-SHA256-RSA2048 mchid="%s",nonce_str="%s",signature="%s",timestamp="%s",serial_no="%s"`,
		c.cfg.MchID, nonce, sig, ts, c.cfg.SerialNo), nil
}

func (c *wechatClient) do(ctx context.Context, method, path string, payload any) (int, []byte, error) {
	var body string
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = string(raw)
	}
	auth, err := c.authorization(method, path, body)
	if err != nil {
		return 0, nil, err
	}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.apiBase+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/json")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := providerHTTPClient.Do(req)
	if err != nil {
		return 0, nil, errors.New(describeHTTPError(err))
	}
	defer resp.Body.Close()
	raw, err := readLimited(resp.Body, maxProviderBodyBytes)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, raw, nil
}

func wechatAPIError(status int, body []byte) error {
	var e struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &e)
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = cleanProviderMessage(string(body))
	}
	if msg == "" {
		msg = "空响应"
	}
	if e.Code != "" {
		return fmt.Errorf("微信支付接口错误 %d [%s] %s", status, e.Code, cleanProviderMessage(msg))
	}
	return fmt.Errorf("微信支付接口错误 %d: %s", status, cleanProviderMessage(msg))
}

type wechatNativeReq struct {
	AppID       string          `json:"appid"`
	MchID       string          `json:"mchid"`
	Description string          `json:"description"`
	OutTradeNo  string          `json:"out_trade_no"`
	TimeExpire  string          `json:"time_expire,omitempty"`
	NotifyURL   string          `json:"notify_url"`
	Amount      wechatAmountReq `json:"amount"`
}

type wechatAmountReq struct {
	Total    int64  `json:"total"`
	Currency string `json:"currency"`
}

type wechatH5Req struct {
	AppID       string            `json:"appid"`
	MchID       string            `json:"mchid"`
	Description string            `json:"description"`
	OutTradeNo  string            `json:"out_trade_no"`
	TimeExpire  string            `json:"time_expire,omitempty"`
	NotifyURL   string            `json:"notify_url"`
	Amount      wechatAmountReq   `json:"amount"`
	SceneInfo   wechatH5SceneInfo `json:"scene_info"`
}

type wechatH5SceneInfo struct {
	PayerClientIP string            `json:"payer_client_ip"`
	H5Info        wechatH5SceneType `json:"h5_info"`
}

type wechatH5SceneType struct {
	Type string `json:"type"`
}

type wechatJSAPIReq struct {
	AppID       string          `json:"appid"`
	MchID       string          `json:"mchid"`
	Description string          `json:"description"`
	OutTradeNo  string          `json:"out_trade_no"`
	TimeExpire  string          `json:"time_expire,omitempty"`
	NotifyURL   string          `json:"notify_url"`
	Amount      wechatAmountReq `json:"amount"`
	Payer       struct {
		OpenID string `json:"openid"`
	} `json:"payer"`
}

func wechatTimeExpire(order *Order) string {
	if remaining := order.ExpireAt - time.Now().Unix(); remaining >= 120 {
		return time.Unix(order.ExpireAt, 0).In(cstZone).Format(time.RFC3339)
	}
	return ""
}

func createWechatNative(ctx context.Context, client *wechatClient, order *Order, subject, notifyURL string) (*DispatchResult, error) {
	reqBody := wechatNativeReq{
		AppID:       client.cfg.AppID,
		MchID:       client.cfg.MchID,
		Description: subject,
		OutTradeNo:  order.TradeNo,
		TimeExpire:  wechatTimeExpire(order),
		NotifyURL:   notifyURL,
		Amount:      wechatAmountReq{Total: order.AmountFen, Currency: "CNY"},
	}
	status, raw, err := client.do(ctx, http.MethodPost, "/v3/pay/transactions/native", reqBody)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, wechatAPIError(status, raw)
	}
	var out struct {
		CodeURL string `json:"code_url"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("微信支付响应解析失败: %w", err)
	}
	if strings.TrimSpace(out.CodeURL) == "" {
		return nil, errors.New("微信支付未返回 code_url")
	}
	return &DispatchResult{Mode: ModeQRCode, CodeURL: out.CodeURL}, nil
}

func createWechatH5(ctx context.Context, client *wechatClient, order *Order, subject, notifyURL, redirectURL string) (*DispatchResult, error) {
	clientIP := strings.TrimSpace(order.ClientIP)
	if clientIP == "" {
		clientIP = "127.0.0.1"
	}
	reqBody := wechatH5Req{
		AppID:       client.cfg.AppID,
		MchID:       client.cfg.MchID,
		Description: subject,
		OutTradeNo:  order.TradeNo,
		TimeExpire:  wechatTimeExpire(order),
		NotifyURL:   notifyURL,
		Amount:      wechatAmountReq{Total: order.AmountFen, Currency: "CNY"},
		SceneInfo: wechatH5SceneInfo{
			PayerClientIP: clientIP,
			H5Info:        wechatH5SceneType{Type: "Wap"},
		},
	}
	status, raw, err := client.do(ctx, http.MethodPost, "/v3/pay/transactions/h5", reqBody)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, wechatAPIError(status, raw)
	}
	var out struct {
		H5URL string `json:"h5_url"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("微信 H5 支付响应解析失败: %w", err)
	}
	h5URL := strings.TrimSpace(out.H5URL)
	if h5URL == "" {
		return nil, errors.New("微信 H5 支付未返回 h5_url")
	}
	u, err := url.Parse(h5URL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("微信 H5 支付返回的 h5_url 无效")
	}
	// 微信 H5 支付完成后通过 h5_url 上的 redirect_url 跳回商户页面；这里跳回本地收银台，
	// 由收银台轮询订单状态并自动返回业务系统 return_url。
	q := u.Query()
	q.Set("redirect_url", redirectURL)
	u.RawQuery = q.Encode()
	return &DispatchResult{Mode: ModeH5, PayURL: u.String()}, nil
}

func createWechatJSAPI(ctx context.Context, client *wechatClient, order *Order, subject, notifyURL string) (*DispatchResult, error) {
	openID := strings.TrimSpace(order.OpenID)
	if openID == "" {
		return nil, errors.New("微信 JSAPI 支付缺少 openid")
	}
	reqBody := wechatJSAPIReq{
		AppID:       client.cfg.AppID,
		MchID:       client.cfg.MchID,
		Description: subject,
		OutTradeNo:  order.TradeNo,
		TimeExpire:  wechatTimeExpire(order),
		NotifyURL:   notifyURL,
		Amount:      wechatAmountReq{Total: order.AmountFen, Currency: "CNY"},
	}
	reqBody.Payer.OpenID = openID
	status, raw, err := client.do(ctx, http.MethodPost, "/v3/pay/transactions/jsapi", reqBody)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, wechatAPIError(status, raw)
	}
	var out struct {
		PrepayID string `json:"prepay_id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("微信 JSAPI 支付响应解析失败: %w", err)
	}
	if strings.TrimSpace(out.PrepayID) == "" {
		return nil, errors.New("微信 JSAPI 支付未返回 prepay_id")
	}
	return &DispatchResult{Mode: ModeJSAPI, PrepayID: out.PrepayID}, nil
}

// dispatchWechat 按付款人场景选择支付产品：
//   - PC：Native 扫码；
//   - 手机浏览器：H5 支付（失败自动回落 Native 扫码）；
//   - 微信内浏览器：配置公众号 AppSecret 且已有 openid 时走 JSAPI，否则回落 Native 扫码（长按识别二维码）。
func dispatchWechat(ctx context.Context, cfg ChannelConfig, order *Order, subject, baseURL string) (*DispatchResult, error) {
	client, err := newWechatClient(cfg)
	if err != nil {
		return nil, err
	}
	notifyURL := publicURL(baseURL, "/notify/wechat/"+order.ChannelID)
	payRedirectURL := publicURL(baseURL, "/pay/"+order.TradeNo)
	scene := NormalizeScene(order.PayScene)
	switch scene {
	case SceneWeChat:
		if client.cfg.MPSecret != "" && strings.TrimSpace(order.OpenID) != "" {
			jsRes, jsErr := createWechatJSAPI(ctx, client, order, subject, notifyURL)
			if jsErr == nil {
				return jsRes, nil
			}
			native, natErr := createWechatNative(ctx, client, order, subject, notifyURL)
			if natErr == nil {
				native.Note = "微信内 JSAPI 下单失败，已回落扫码：" + cleanProviderMessage(jsErr.Error())
				return native, nil
			}
			return nil, fmt.Errorf("JSAPI 下单失败: %s；扫码回落失败: %s", cleanProviderMessage(jsErr.Error()), cleanProviderMessage(natErr.Error()))
		}
		native, natErr := createWechatNative(ctx, client, order, subject, notifyURL)
		if natErr == nil {
			if client.cfg.MPSecret == "" {
				native.Note = "未配置公众号 AppSecret，微信内使用长按识别二维码"
			} else {
				native.Note = "未取得微信 openid，已回落扫码"
			}
		}
		return native, natErr
	case SceneMobile, SceneAlipay:
		h5, h5Err := createWechatH5(ctx, client, order, subject, notifyURL, payRedirectURL)
		if h5Err == nil {
			return h5, nil
		}
		native, natErr := createWechatNative(ctx, client, order, subject, notifyURL)
		if natErr == nil {
			native.Note = "微信 H5 下单失败，已回落扫码：" + cleanProviderMessage(h5Err.Error())
			return native, nil
		}
		return nil, fmt.Errorf("微信 H5 下单失败: %s；扫码回落失败: %s", cleanProviderMessage(h5Err.Error()), cleanProviderMessage(natErr.Error()))
	default:
		return createWechatNative(ctx, client, order, subject, notifyURL)
	}
}

// buildWechatJSAPIParams 生成收银台内 WeixinJSBridge.invoke('getBrandWCPayRequest') 需要的参数。
func buildWechatJSAPIParams(cfg ChannelConfig, prepayID string) (map[string]string, error) {
	prepayID = strings.TrimSpace(prepayID)
	if prepayID == "" {
		return nil, errors.New("缺少 prepay_id")
	}
	client, err := newWechatClient(cfg)
	if err != nil {
		return nil, err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := strings.ToUpper(RandomHex(16))
	pkg := "prepay_id=" + prepayID
	message := client.cfg.AppID + "\n" + ts + "\n" + nonce + "\n" + pkg + "\n"
	sig, err := RSASignSHA256Base64(client.privKey, message)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"appId":     client.cfg.AppID,
		"timeStamp": ts,
		"nonceStr":  nonce,
		"package":   pkg,
		"signType":  "RSA",
		"paySign":   sig,
	}, nil
}

func queryWechat(ctx context.Context, cfg ChannelConfig, order *Order) (*QueryResult, error) {
	client, err := newWechatClient(cfg)
	if err != nil {
		return nil, err
	}
	path := "/v3/pay/transactions/out-trade-no/" + url.PathEscape(order.TradeNo) + "?mchid=" + url.QueryEscape(client.cfg.MchID)
	status, raw, err := client.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, wechatAPIError(status, raw)
	}
	var out struct {
		TradeState    string `json:"trade_state"`
		TransactionID string `json:"transaction_id"`
		Amount        struct {
			Total int64 `json:"total"`
		} `json:"amount"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("微信支付查单响应解析失败: %w", err)
	}
	res := &QueryResult{UpstreamNo: out.TransactionID, AmountFen: out.Amount.Total}
	switch out.TradeState {
	case "SUCCESS":
		res.Paid = true
	case "CLOSED", "REVOKED", "PAYERROR":
		res.Closed = true
	}
	return res, nil
}

func closeWechat(ctx context.Context, cfg ChannelConfig, order *Order) error {
	client, err := newWechatClient(cfg)
	if err != nil {
		return err
	}
	path := "/v3/pay/transactions/out-trade-no/" + url.PathEscape(order.TradeNo) + "/close"
	status, raw, err := client.do(ctx, http.MethodPost, path, map[string]string{"mchid": client.cfg.MchID})
	if err != nil {
		return err
	}
	if status == http.StatusNoContent || (status >= 200 && status < 300) {
		return nil
	}
	return wechatAPIError(status, raw)
}

func parseWechatNotify(cfg ChannelConfig, headers http.Header, body []byte) (*NotifyResult, error) {
	client, err := newWechatClient(cfg)
	if err != nil {
		return nil, err
	}
	ts := strings.TrimSpace(headers.Get("Wechatpay-Timestamp"))
	nonce := strings.TrimSpace(headers.Get("Wechatpay-Nonce"))
	sig := strings.TrimSpace(headers.Get("Wechatpay-Signature"))
	if ts == "" || nonce == "" || sig == "" {
		return nil, errors.New("回调缺少微信支付签名头")
	}
	tsNum, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return nil, errors.New("回调时间戳无效")
	}
	delta := time.Now().Unix() - tsNum
	if delta < 0 {
		delta = -delta
	}
	if delta > 300 {
		return nil, errors.New("回调时间戳超出允许范围")
	}
	if client.cfg.PlatformSerial != "" {
		serial := strings.TrimSpace(headers.Get("Wechatpay-Serial"))
		if serial != "" && !strings.EqualFold(serial, client.cfg.PlatformSerial) {
			return nil, errors.New("回调平台公钥序列号不匹配")
		}
	}
	if err := RSAVerifySHA256Base64(client.platKey, ts+"\n"+nonce+"\n"+string(body)+"\n", sig); err != nil {
		return nil, fmt.Errorf("微信支付回调验签失败: %w", err)
	}
	var envelope struct {
		EventType string `json:"event_type"`
		Resource  struct {
			Algorithm      string `json:"algorithm"`
			Ciphertext     string `json:"ciphertext"`
			AssociatedData string `json:"associated_data"`
			Nonce          string `json:"nonce"`
		} `json:"resource"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("微信支付回调解析失败: %w", err)
	}
	if envelope.EventType != "" && envelope.EventType != "TRANSACTION.SUCCESS" {
		return &NotifyResult{Paid: false}, nil
	}
	if envelope.Resource.Algorithm != "" && envelope.Resource.Algorithm != "AEAD_AES_256_GCM" {
		return nil, errors.New("微信支付回调解密算法不支持")
	}
	if envelope.Resource.Nonce == "" || envelope.Resource.Ciphertext == "" {
		return nil, errors.New("微信支付回调缺少密文字段")
	}
	plain, err := decryptWechatAESGCM([]byte(client.cfg.APIv3Key), envelope.Resource.Nonce, envelope.Resource.AssociatedData, envelope.Resource.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("微信支付回调解密失败: %w", err)
	}
	var data struct {
		MchID         string `json:"mchid"`
		AppID         string `json:"appid"`
		OutTradeNo    string `json:"out_trade_no"`
		TransactionID string `json:"transaction_id"`
		TradeState    string `json:"trade_state"`
		Amount        struct {
			Total int64 `json:"total"`
		} `json:"amount"`
	}
	if err := json.Unmarshal(plain, &data); err != nil {
		return nil, fmt.Errorf("微信支付回调明文解析失败: %w", err)
	}
	if data.MchID != client.cfg.MchID {
		return nil, errors.New("微信支付回调商户号不匹配")
	}
	if data.AppID != "" && data.AppID != client.cfg.AppID {
		return nil, errors.New("微信支付回调 AppID 不匹配")
	}
	return &NotifyResult{
		OutTradeNo: data.OutTradeNo,
		UpstreamNo: data.TransactionID,
		AmountFen:  data.Amount.Total,
		Paid:       data.TradeState == "SUCCESS",
	}, nil
}

func decryptWechatAESGCM(key []byte, nonce, aad, ciphertextB64 string) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("APIv3 密钥长度必须为 32 字节，当前 %d", len(key))
	}
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, []byte(nonce), ciphertext, []byte(aad))
}

// encryptWechatAESGCM 供测试构造合法回调。
func encryptWechatAESGCM(key []byte, nonce, aad string, plain []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, []byte(nonce), plain, []byte(aad))
	return base64.StdEncoding.EncodeToString(ct), nil
}
