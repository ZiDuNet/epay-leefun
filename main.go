package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("")
	envPath, envErr := loadRuntimeEnv()
	if envErr != nil {
		log.Fatalf("加载环境文件失败: %v", envErr)
	}
	if envPath != "" {
		log.Printf("[env] 已加载环境文件：%s", envPath)
	}
	cfg, err := LoadConfig()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	if err := run(cfg); err != nil {
		log.Fatalf("服务退出: %v", err)
	}
}

func run(cfg *Config) error {
	store, err := OpenStore(cfg.DataDir)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	app, err := NewApp(cfg, store)
	if err != nil {
		return err
	}

	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	boot, err := app.Bootstrap(rootCtx)
	if err != nil {
		return err
	}
	log.Printf("EPay 聚合支付网关 v%s 启动中", Version)
	if boot.AdminGeneratedPass != "" {
		log.Printf("[bootstrap] 已创建管理员 %s，随机初始密码：%s（仅本次显示，请立即保存）", boot.AdminUsername, boot.AdminGeneratedPass)
	} else if boot.AdminSynced && cfg.AdminPassword != "" {
		log.Printf("[bootstrap] 管理员 %s 已按环境变量 ADMIN_PASSWORD 同步", boot.AdminUsername)
	}
	if boot.MerchantWasSeeded {
		if boot.MerchantGenerated {
			log.Printf("[bootstrap] 已初始化默认商户 PID=%s，随机密钥：%s（仅本次显示，可在后台查看或重置）", boot.MerchantPID, boot.MerchantSecret)
		} else {
			log.Printf("[bootstrap] 已初始化默认商户 PID=%s（密钥来自 EPAY_KEY）", boot.MerchantPID)
		}
	}
	if boot.PlatformRSAKeyGenerated {
		log.Printf("[bootstrap] 已生成平台 RSA 密钥对，公钥可在后台「系统设置」查看；RSA 商户回调将使用该密钥签名")
	}

	// 后台任务
	var workers sync.WaitGroup
	startWorker := func(fn func(context.Context)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			fn(rootCtx)
		}()
	}
	app.notifier.Start(rootCtx)
	startWorker(func(ctx context.Context) {
		runTicker(ctx, cfg.SweepInterval, func(ctx context.Context) {
			n, err := app.ExpireOrders(ctx, time.Now().Unix())
			if err != nil && ctx.Err() == nil {
				log.Printf("[order] 超时关单扫描失败: %v", err)
			} else if n > 0 {
				log.Printf("[order] 已关闭 %d 笔超时订单", n)
			}
		})
	})
	startWorker(func(ctx context.Context) {
		runTicker(ctx, cfg.ReconcileInterval, func(ctx context.Context) {
			app.ReconcileOnce(ctx)
		})
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() {
		log.Printf("监听地址：%s", cfg.ListenAddr)
		log.Printf("管理后台：%s（路径前缀 %q，数据目录 %s）", cfg.Path("/admin"), cfg.PathPrefix, cfg.DataDir)
		serveErr <- srv.ListenAndServe()
	}()

	var runErr error
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			runErr = err
		}
	case <-rootCtx.Done():
		log.Printf("收到退出信号，正在关闭服务…")
	}

	stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("[shutdown] HTTP 服务关闭异常: %v", err)
		_ = srv.Close()
	}
	workers.Wait()
	app.notifier.Wait()
	if runErr == nil {
		log.Printf("服务已退出")
	}
	return runErr
}

func runTicker(ctx context.Context, interval time.Duration, fn func(context.Context)) {
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fn(ctx)
		}
	}
}
