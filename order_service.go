package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
	"unicode"
)

var (
	ErrAmountMismatch = errors.New("支付金额与订单不一致")
	ErrNoChannel      = errors.New("当前支付方式未配置可用渠道")
)

type CreateOrderInput struct {
	Pid        string
	Type       string
	OutTradeNo string
	Name       string
	Money      string
	NotifyURL  string
	ReturnURL  string
	ClientIP   string
	Device     string
	Source     string
}

func (a *App) addEvent(ctx context.Context, tradeNo, kind, message, detail string) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := a.store.AddOrderEvent(ctx, tradeNo, kind, message, detail, time.Now().Unix()); err != nil {
		log.Printf("[event] %s %s: %v", tradeNo, kind, err)
	}
}

func detachedTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(ctx), d)
}

func (a *App) channelsForType(ctx context.Context, payType string) ([]Channel, error) {
	all, err := a.store.ListChannels(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Channel, 0, len(all))
	for _, ch := range all {
		if ch.Enabled && ch.SupportsType(payType) {
			out = append(out, ch)
		}
	}
	return out, nil
}

func validateOutTradeNo(out string) error {
	if out == "" {
		return errors.New("缺少商户订单号 out_trade_no")
	}
	if len(out) > 64 {
		return errors.New("商户订单号 out_trade_no 不能超过 64 个字符")
	}
	for _, r := range out {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("商户订单号 out_trade_no 不能包含空白或控制字符")
		}
	}
	return nil
}

// CreateOrder 创建（或幂等返回）本地订单。调用方已完成商户与签名校验。
func (a *App) CreateOrder(ctx context.Context, in CreateOrderInput, m *Merchant) (*Order, bool, error) {
	if m == nil {
		return nil, false, errors.New("商户不存在")
	}
	payType, err := NormalizePayType(in.Type)
	if err != nil {
		return nil, false, err
	}
	if !m.AllowsType(payType) {
		return nil, false, fmt.Errorf("当前商户未开通支付方式: %s", payType)
	}
	amountFen, err := ParseAmountToFen(in.Money)
	if err != nil {
		return nil, false, err
	}
	settings, err := a.store.GetSettings(ctx)
	if err != nil {
		return nil, false, err
	}
	minFen, err := ParseAmountToFen(settings.MinAmount)
	if err != nil {
		minFen = 1
	}
	if amountFen < minFen {
		return nil, false, fmt.Errorf("金额低于最小限制 %s 元", FenToYuan(minFen))
	}
	outTradeNo := strings.TrimSpace(in.OutTradeNo)
	if err := validateOutTradeNo(outTradeNo); err != nil {
		return nil, false, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = strings.TrimSpace(settings.DefaultOrderName)
	}
	if name == "" {
		name = "商品订单"
	}
	name = TruncateRunes(name, 100)

	notifyURL := strings.TrimSpace(in.NotifyURL)
	if notifyURL == "" {
		return nil, false, errors.New("缺少异步通知地址 notify_url")
	}
	if len(notifyURL) > 2048 {
		return nil, false, errors.New("notify_url 过长")
	}
	if _, err := validateHTTPURL(notifyURL); err != nil {
		return nil, false, fmt.Errorf("notify_url 无效: %w", err)
	}
	returnURL := strings.TrimSpace(in.ReturnURL)
	if returnURL != "" {
		if len(returnURL) > 2048 {
			return nil, false, errors.New("return_url 过长")
		}
		if _, err := validateHTTPURL(returnURL); err != nil {
			return nil, false, fmt.Errorf("return_url 无效: %w", err)
		}
	}
	availableChannels, err := a.channelsForType(ctx, payType)
	if err != nil {
		return nil, false, err
	}
	if len(availableChannels) == 0 {
		return nil, false, fmt.Errorf("%w: %s", ErrNoChannel, payType)
	}

	now := time.Now().Unix()
	existing, err := a.store.GetLatestOrderByOut(ctx, m.PID, outTradeNo)
	if err == nil {
		switch existing.Status {
		case StatusPaid:
			return nil, false, fmt.Errorf("商户订单号 %s 已支付，请勿重复提交", outTradeNo)
		case StatusPending:
			if existing.ExpireAt > 0 && now >= existing.ExpireAt && settings.AutoClose {
				_, _ = a.CloseOrder(ctx, existing.TradeNo, "expired")
			} else {
				if existing.AmountFen == amountFen && existing.Type == payType {
					return existing, true, nil
				}
				return nil, false, fmt.Errorf("商户订单号 %s 已存在待支付订单且金额或支付方式不一致", outTradeNo)
			}
		}
	} else if !errors.Is(err, ErrNotFound) {
		return nil, false, err
	}

	ttl := time.Duration(settings.OrderTTLMinutes) * time.Minute
	if ttl < time.Minute {
		ttl = 30 * time.Minute
	}
	now = time.Now().Unix()
	clientIP := TruncateRunes(strings.TrimSpace(in.ClientIP), 64)
	device := TruncateRunes(strings.TrimSpace(in.Device), 32)
	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = "epay"
	}
	for attempt := 0; attempt < 5; attempt++ {
		o := &Order{
			TradeNo:     "E" + time.Now().Format("20060102150405") + RandomHex(5),
			OutTradeNo:  outTradeNo,
			PID:         m.PID,
			Type:        payType,
			Name:        name,
			AmountFen:   amountFen,
			Status:      StatusPending,
			NotifyURL:   notifyURL,
			ReturnURL:   returnURL,
			ClientIP:    clientIP,
			Device:      device,
			Source:      source,
			CreatedAt:   now,
			ExpireAt:    now + int64(ttl/time.Second),
			LastQueryAt: now,
			UpdatedAt:   now,
		}
		err := a.store.InsertOrder(ctx, o)
		if err == nil {
			a.addEvent(ctx, o.TradeNo, "created", "订单已创建", fmt.Sprintf("商户单号：%s；方式：%s；金额：¥%s；商品：%s", o.OutTradeNo, o.Type, o.Money(), o.Name))
			return o, false, nil
		}
		if !strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return nil, false, err
		}
		latest, lerr := a.store.GetLatestOrderByOut(ctx, m.PID, outTradeNo)
		if lerr == nil {
			if latest.Status == StatusPaid {
				return nil, false, fmt.Errorf("商户订单号 %s 已支付，请勿重复提交", outTradeNo)
			}
			if latest.Status == StatusPending && latest.AmountFen == amountFen && latest.Type == payType {
				return latest, true, nil
			}
			if latest.Status == StatusPending {
				return nil, false, fmt.Errorf("商户订单号 %s 已存在待支付订单且金额或支付方式不一致", outTradeNo)
			}
		}
		// 极少数 trade_no 冲突：重新生成再试。
	}
	return nil, false, errors.New("创建订单失败，请重试")
}

func dispatchResultUsable(res *DispatchResult) bool {
	if res == nil {
		return false
	}
	switch res.Mode {
	case ModeJSAPI:
		return strings.TrimSpace(res.PrepayID) != ""
	case ModeQRCode, ModeImage:
		return strings.TrimSpace(res.CodeURL) != ""
	case ModeRedirect, ModePage, ModeH5, ModeWap:
		return strings.TrimSpace(res.PayURL) != ""
	default:
		return strings.TrimSpace(res.CodeURL) != "" || strings.TrimSpace(res.PayURL) != ""
	}
}

// EnsureDispatched 在订单尚未获得有效支付信息时，按优先级逐个渠道派单，失败自动切换。
// scene 为付款人浏览器场景（pc / mobile / wechat / alipay），决定直连渠道使用哪种支付产品。
func (a *App) EnsureDispatched(ctx context.Context, order *Order, base, scene string) (*Order, error) {
	if order == nil {
		return nil, errors.New("订单为空")
	}
	scene = NormalizeScene(scene)
	if scene == "" {
		scene = ScenePC
	}
	unlock := a.dispatchK.Lock(order.TradeNo)
	defer unlock()

	cur, err := a.store.GetOrderByTradeNo(ctx, order.TradeNo)
	if err != nil {
		return nil, err
	}
	if cur.Status != StatusPending {
		return cur, nil
	}
	dispatched := cur.Mode != "" && (cur.CodeURL != "" || cur.PayURL != "" || (cur.Mode == ModeJSAPI && cur.PrepayID != ""))
	if dispatched {
		return cur, nil
	}
	if strings.TrimSpace(base) == "" {
		base = a.PublicBase(nil)
	}
	if strings.TrimSpace(base) == "" {
		msg := "未配置对外访问地址（系统设置 → 对外访问地址）"
		_ = a.store.SetOrderLastError(ctx, cur.TradeNo, msg, time.Now().Unix())
		cur.LastError = msg
		return cur, errors.New(msg)
	}
	channels, err := a.channelsForType(ctx, cur.Type)
	if err != nil {
		return cur, err
	}
	if len(channels) == 0 {
		msg := fmt.Sprintf("支付方式 %s 暂无可用渠道", cur.Type)
		_ = a.store.SetOrderLastError(ctx, cur.TradeNo, msg, time.Now().Unix())
		cur.LastError = msg
		a.addEvent(ctx, cur.TradeNo, "dispatch_failed", "没有可用支付渠道", msg)
		return cur, fmt.Errorf("%w: %s", ErrNoChannel, cur.Type)
	}
	settings, _ := a.store.GetSettings(ctx)
	rules, _ := a.store.ListNameRules(ctx)

	var failures []string
	for _, ch := range channels {
		if err := ctx.Err(); err != nil {
			failures = append(failures, "请求已取消")
			break
		}
		resolved := ResolveProductName(rules, cur.PID, cur.Name, ch.Kind, ch.ID, cur.TradeNo, cur.Money(), settings.DefaultOrderName)
		subject := ChannelSubject(ch.Kind, resolved.Name)
		dispatchOrder := *cur
		dispatchOrder.ChannelID = ch.ID
		dispatchOrder.PayScene = scene
		if ch.Kind == KindEpay {
			dispatchOrder.Device = upstreamDevice(scene)
		}

		callCtx, cancel := context.WithTimeout(ctx, providerRequestTimout+2*time.Second)
		res, dispatchErr := dispatchToChannel(callCtx, ch, &dispatchOrder, subject, base)
		cancel()

		if dispatchErr == nil && dispatchResultUsable(res) {
			saveCtx, saveCancel := detachedTimeout(ctx, 5*time.Second)
			upd := *cur
			upd.ChannelID = ch.ID
			upd.ChannelName = ch.Name
			upd.ChannelKind = ch.Kind
			upd.ChannelNameUsed = subject
			upd.PayScene = scene
			upd.PrepayID = res.PrepayID
			upd.Mode = res.Mode
			upd.CodeURL = res.CodeURL
			upd.PayURL = res.PayURL
			upd.UpstreamTradeNo = res.UpstreamTradeNo
			upd.LastError = ""
			now := time.Now().Unix()
			if err := a.store.SetOrderDispatch(saveCtx, &upd, now); err != nil {
				saveCancel()
				return cur, err
			}
			ruleInfo := "未匹配规则，沿用原商品名"
			if resolved.Rule != nil {
				ruleInfo = fmt.Sprintf("规则 #%d %s（%s）", resolved.Rule.ID, resolved.Rule.Label, resolved.Rule.Scope)
			}
			noteInfo := ""
			if strings.TrimSpace(res.Note) != "" {
				noteInfo = "；说明：" + res.Note
			}
			a.addEvent(saveCtx, cur.TradeNo, "dispatch_success",
				fmt.Sprintf("已派单到渠道「%s」", ch.Name),
				fmt.Sprintf("场景：%s；渠道类型：%s；商品名：%s → %s；%s；模式：%s%s", SceneLabel(scene), ch.Kind, cur.Name, subject, ruleInfo, res.Mode, noteInfo))
			fresh, ferr := a.store.GetOrderByTradeNo(saveCtx, cur.TradeNo)
			saveCancel()
			if ferr == nil {
				return fresh, nil
			}
			upd.LastError = ""
			return &upd, nil
		}

		msg := "渠道未返回有效支付信息"
		if dispatchErr != nil {
			msg = cleanProviderMessage(dispatchErr.Error())
		}
		failures = append(failures, fmt.Sprintf("%s: %s", ch.Name, msg))
		saveCtx, saveCancel := detachedTimeout(ctx, 5*time.Second)
		a.addEvent(saveCtx, cur.TradeNo, "dispatch_failed",
			fmt.Sprintf("渠道「%s」派单失败，尝试下一个渠道", ch.Name),
			fmt.Sprintf("场景：%s；渠道类型：%s；商品名：%s → %s；错误：%s", SceneLabel(scene), ch.Kind, cur.Name, subject, msg))
		saveCancel()
	}

	combined := TruncateRunes(strings.Join(failures, "；"), 500)
	if combined == "" {
		combined = "派单失败"
	}
	saveCtx, saveCancel := detachedTimeout(ctx, 5*time.Second)
	_ = a.store.SetOrderLastError(saveCtx, cur.TradeNo, combined, time.Now().Unix())
	saveCancel()
	cur.LastError = combined
	return cur, errors.New(combined)
}

func (a *App) QueryOrderChannel(ctx context.Context, order *Order) (*QueryResult, error) {
	if order == nil || strings.TrimSpace(order.ChannelID) == "" {
		return nil, errors.New("订单没有关联支付渠道")
	}
	ch, err := a.store.GetChannel(ctx, order.ChannelID)
	if err != nil {
		return nil, fmt.Errorf("支付渠道不存在: %w", err)
	}
	return queryFromChannel(ctx, *ch, order)
}

// ApplyPayment 核对金额并幂等标记已支付；成功后触发商户回调。
func (a *App) ApplyPayment(ctx context.Context, tradeNo string, amountFen int64, upstreamNo, paidBy string) (bool, *Order, error) {
	o, err := a.store.GetOrderByTradeNo(ctx, tradeNo)
	if err != nil {
		return false, nil, err
	}
	if amountFen > 0 && o.AmountFen != amountFen {
		return false, o, fmt.Errorf("%w: 订单 %s 元，回调 %s 元", ErrAmountMismatch, o.Money(), FenToYuan(amountFen))
	}
	now := time.Now().Unix()
	updated, changed, err := a.store.MarkOrderPaid(ctx, tradeNo, upstreamNo, paidBy, now)
	if err != nil {
		return false, nil, err
	}
	if changed {
		a.addEvent(ctx, tradeNo, "paid", "支付成功",
			fmt.Sprintf("来源：%s；渠道单号：%s；金额：¥%s", paidBy, upstreamNo, o.Money()))
		if a.notifier != nil {
			a.notifier.Trigger(tradeNo)
		}
		log.Printf("[pay] %s paid type=%s channel=%s money=%s by=%s", tradeNo, o.Type, o.ChannelName, o.Money(), paidBy)
	}
	return changed, updated, nil
}

// CloseOrder 关闭待支付订单（本地先落关闭，随后尽力关闭渠道订单）。
func (a *App) CloseOrder(ctx context.Context, tradeNo, reason string) (*Order, error) {
	o, err := a.store.GetOrderByTradeNo(ctx, tradeNo)
	if err != nil {
		return nil, err
	}
	if o.Status != StatusPending {
		return o, nil
	}
	changed, err := a.store.CloseOrderPending(ctx, tradeNo, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	if changed {
		a.addEvent(ctx, tradeNo, "closed", "订单已关闭", "原因："+reason)
		if o.ChannelID != "" {
			if ch, cerr := a.store.GetChannel(ctx, o.ChannelID); cerr == nil {
				closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				if closerr := closeAtChannel(closeCtx, *ch, o); closerr != nil {
					a.addEvent(closeCtx, tradeNo, "provider_close_failed", "关闭渠道订单失败（本地已关闭）", cleanProviderMessage(closerr.Error()))
				}
				cancel()
			}
		}
	}
	return a.store.GetOrderByTradeNo(ctx, tradeNo)
}

// ExpireOrders 扫描并关闭已到期未支付订单，返回本次关闭数量。
func (a *App) ExpireOrders(ctx context.Context, now int64) (int, error) {
	closed, err := a.store.ExpireOrders(ctx, now, 50)
	if err != nil || len(closed) == 0 {
		return len(closed), err
	}
	for i := range closed {
		a.addEvent(ctx, closed[i].TradeNo, "closed", "订单超时自动关闭", fmt.Sprintf("有效期至：%s", time.Unix(closed[i].ExpireAt, 0).Format("2006-01-02 15:04:05")))
	}
	// 尽力关闭渠道侧订单，限制并发，避免拖慢关单巡检。
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i := range closed {
		o := closed[i]
		if o.ChannelID == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ch, cerr := a.store.GetChannel(cctx, o.ChannelID)
			if cerr != nil {
				return
			}
			if cerr := closeAtChannel(cctx, *ch, &o); cerr != nil {
				log.Printf("[order] 渠道关单失败 %s channel=%s: %v", o.TradeNo, o.ChannelName, cerr)
			}
		}()
	}
	wg.Wait()
	return len(closed), nil
}

// ReconcileOnce 主动查询未支付订单，补偿丢失的回调，并同步渠道侧已关闭状态。
func (a *App) ReconcileOnce(ctx context.Context) {
	now := time.Now()
	staleBefore := now.Add(-a.cfg.ReconcileInterval).Unix()
	orders, err := a.store.ListPendingForReconcile(ctx, now.Unix(), staleBefore, 100)
	if err != nil {
		log.Printf("[reconcile] 查询待对账订单失败: %v", err)
		return
	}
	for i := range orders {
		if ctx.Err() != nil {
			return
		}
		o := orders[i]
		if err := a.store.TouchOrderQuery(ctx, o.TradeNo, now.Unix()); err != nil {
			continue
		}
		ch, err := a.store.GetChannel(ctx, o.ChannelID)
		if err != nil {
			continue
		}
		qctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		res, err := queryFromChannel(qctx, *ch, &o)
		cancel()
		if err != nil {
			log.Printf("[reconcile] %s 查单失败: %v", o.TradeNo, cleanProviderMessage(err.Error()))
			continue
		}
		if res.Paid {
			if res.AmountFen > 0 && res.AmountFen != o.AmountFen {
				log.Printf("[reconcile] %s 金额不符 order=%d provider=%d", o.TradeNo, o.AmountFen, res.AmountFen)
				a.addEvent(ctx, o.TradeNo, "reconcile_mismatch", "主动查单金额不一致", fmt.Sprintf("订单金额 ¥%s，渠道返回 ¥%s", o.Money(), FenToYuan(res.AmountFen)))
				continue
			}
			changed, _, err := a.ApplyPayment(ctx, o.TradeNo, res.AmountFen, res.UpstreamNo, "query")
			if err != nil {
				log.Printf("[reconcile] %s 补记失败: %v", o.TradeNo, err)
				continue
			}
			if changed {
				a.addEvent(ctx, o.TradeNo, "reconcile_paid", "主动查单补记成功", fmt.Sprintf("渠道：%s；渠道单号：%s", o.ChannelName, res.UpstreamNo))
				log.Printf("[reconcile] %s 主动查单补记成功", o.TradeNo)
			}
			continue
		}
		if res.Closed && o.Status == StatusPending {
			changed, err := a.store.CloseOrderPending(ctx, o.TradeNo, time.Now().Unix())
			if err == nil && changed {
				a.addEvent(ctx, o.TradeNo, "closed", "渠道侧已关闭订单", fmt.Sprintf("渠道：%s", o.ChannelName))
			}
		}
	}
}
