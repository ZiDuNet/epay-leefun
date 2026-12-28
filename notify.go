package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// paymentParams 生成标准易支付通知/同步返回参数，并按商户签名方式生成 MD5 或 RSA 签名。
func (a *App) paymentParams(ctx context.Context, o *Order, m *Merchant) (map[string]string, error) {
	params := map[string]string{
		"pid":          o.PID,
		"trade_no":     o.TradeNo,
		"out_trade_no": o.OutTradeNo,
		"type":         o.Type,
		"name":         o.Name,
		"money":        o.Money(),
		"trade_status": "TRADE_SUCCESS",
	}
	if m.IsRSA() {
		params["sign_type"] = "RSA"
		params["timestamp"] = strconv.FormatInt(time.Now().Unix(), 10)
		// go-epay 的 RSA 验签拒绝值中包含 &，通知中仅商品名可能出现该字符。
		params["name"] = strings.ReplaceAll(params["name"], "&", " ")
		key, err := a.platformRSAPrivateKey(ctx)
		if err != nil {
			return nil, err
		}
		if err := EpayRSASignParams(params, key, false); err != nil {
			return nil, err
		}
		return params, nil
	}
	params["sign_type"] = "MD5"
	params["sign"] = EpaySign(params, m.Secret)
	return params, nil
}

func appendQueryParams(target string, params map[string]string) (string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	q := u.Query()
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	for _, k := range keys {
		q.Set(k, params[k])
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// SignedReturnURL 生成带签名的同步返回地址；未支付或没有 return_url 时返回原地址。
func (a *App) SignedReturnURL(ctx context.Context, o *Order) string {
	if o == nil || strings.TrimSpace(o.ReturnURL) == "" {
		return ""
	}
	if o.Status != StatusPaid {
		return o.ReturnURL
	}
	m, err := a.store.GetMerchant(ctx, o.PID)
	if err != nil {
		return o.ReturnURL
	}
	params, err := a.paymentParams(ctx, o, m)
	if err != nil {
		return o.ReturnURL
	}
	target, err := appendQueryParams(o.ReturnURL, params)
	if err != nil {
		return o.ReturnURL
	}
	return target
}

type Notifier struct {
	app     *App
	trigger chan string
	client  *http.Client
	started atomic.Bool
	wg      sync.WaitGroup
}

func NewNotifier(app *App) *Notifier {
	return &Notifier{
		app:     app,
		trigger: make(chan string, 1024),
		client:  &http.Client{Timeout: 10 * time.Second},
	}
}

// Start 启动 4 个回调 worker 与定时重试扫描；可重复调用但只会启动一次。
func (n *Notifier) Start(ctx context.Context) {
	if !n.started.CompareAndSwap(false, true) {
		return
	}
	for i := 0; i < 4; i++ {
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case tradeNo := <-n.trigger:
					n.SendNow(ctx, tradeNo)
				}
			}
		}()
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				due, err := n.app.store.ListDueNotifications(ctx, time.Now().Unix(), 100)
				if err != nil {
					if ctx.Err() == nil {
						log.Printf("[notify] 读取待回调队列失败: %v", err)
					}
					continue
				}
				for _, o := range due {
					n.Trigger(o.TradeNo)
				}
			}
		}
	}()
}

func (n *Notifier) Wait() {
	n.wg.Wait()
}

func (n *Notifier) Trigger(tradeNo string) {
	if n == nil || strings.TrimSpace(tradeNo) == "" {
		return
	}
	select {
	case n.trigger <- tradeNo:
	default:
		// 队列满时由 5 秒扫描兜底，不阻塞支付回调线程。
	}
}

func notifyBackoff(attempt int) time.Duration {
	schedule := []time.Duration{
		15 * time.Second,
		time.Minute,
		5 * time.Minute,
		15 * time.Minute,
		30 * time.Minute,
		time.Hour,
		2 * time.Hour,
		4 * time.Hour,
	}
	if attempt < 1 {
		attempt = 1
	}
	if attempt > len(schedule) {
		return schedule[len(schedule)-1]
	}
	return schedule[attempt-1]
}

// SendNow 领取并发送一次商户回调。领取使用数据库条件更新，保证单次成功。
func (n *Notifier) SendNow(ctx context.Context, tradeNo string) {
	if ctx.Err() != nil {
		return
	}
	now := time.Now().Unix()
	claimed, err := n.app.store.ClaimNotify(ctx, tradeNo, now, now+60)
	if err != nil {
		log.Printf("[notify] %s 领取回调失败: %v", tradeNo, err)
		return
	}
	if !claimed {
		return
	}
	finishCtx, finishCancel := detachedTimeout(ctx, 5*time.Second)
	defer finishCancel()

	finishFailure := func(order *Order, msg string) {
		nextTries := 1
		if order != nil {
			nextTries = order.NotifyTries + 1
		}
		nextAt := time.Now().Unix() + int64(notifyBackoff(nextTries)/time.Second)
		if err := n.app.store.FinishNotify(finishCtx, tradeNo, false, msg, nextAt, time.Now().Unix()); err != nil {
			log.Printf("[notify] %s 记录失败结果出错: %v", tradeNo, err)
		}
		n.app.addEvent(finishCtx, tradeNo, "notify_failed", fmt.Sprintf("第 %d 次商户回调失败", nextTries), msg)
	}

	o, err := n.app.store.GetOrderByTradeNo(finishCtx, tradeNo)
	if err != nil {
		log.Printf("[notify] %s 读取订单失败: %v", tradeNo, err)
		return
	}
	if o.Status != StatusPaid {
		return
	}
	if strings.TrimSpace(o.NotifyURL) == "" {
		_ = n.app.store.FinishNotify(finishCtx, tradeNo, true, "", 0, time.Now().Unix())
		return
	}
	m, err := n.app.store.GetMerchant(finishCtx, o.PID)
	if err != nil {
		finishFailure(o, "商户不存在，无法签名回调")
		return
	}
	params, err := n.app.paymentParams(finishCtx, o, m)
	if err != nil {
		finishFailure(o, "生成商户回调签名失败: "+err.Error())
		return
	}
	target, err := appendQueryParams(o.NotifyURL, params)
	if err != nil {
		finishFailure(o, "回调地址无效: "+err.Error())
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
	if err != nil {
		cancel()
		finishFailure(o, "构造回调请求失败")
		return
	}
	req.Header.Set("User-Agent", "epay-aggregator/"+Version)
	resp, err := n.client.Do(req)
	if err != nil {
		cancel()
		finishFailure(o, "请求回调地址失败: "+describeHTTPError(err))
		return
	}
	body, _ := readLimited(resp.Body, 64<<10)
	_ = resp.Body.Close()
	cancel()
	bodyText := strings.ToLower(strings.TrimSpace(string(body)))
	ok := resp.StatusCode == http.StatusOK && strings.Contains(bodyText, "success")
	attempt := o.NotifyTries + 1
	if ok {
		if err := n.app.store.FinishNotify(finishCtx, tradeNo, true, "", 0, time.Now().Unix()); err != nil {
			log.Printf("[notify] %s 记录成功结果出错: %v", tradeNo, err)
		}
		n.app.addEvent(finishCtx, tradeNo, "notify_ok", fmt.Sprintf("第 %d 次商户回调成功", attempt), "商户回调地址返回 success")
		log.Printf("[notify] %s 商户回调成功（第 %d 次）", tradeNo, attempt)
		return
	}
	msg := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, cleanProviderMessage(string(body)))
	if resp.StatusCode == http.StatusOK {
		msg = "商户未返回 success: " + cleanProviderMessage(string(body))
	}
	nextAt := time.Now().Unix() + int64(notifyBackoff(attempt)/time.Second)
	if err := n.app.store.FinishNotify(finishCtx, tradeNo, false, msg, nextAt, time.Now().Unix()); err != nil {
		log.Printf("[notify] %s 记录失败结果出错: %v", tradeNo, err)
	}
	n.app.addEvent(finishCtx, tradeNo, "notify_failed", fmt.Sprintf("第 %d 次商户回调失败", attempt), msg)
	log.Printf("[notify] %s 第 %d 次商户回调失败: %s", tradeNo, attempt, msg)
}
