package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const Version = "1.1.0"

// Config 是仅由环境变量决定的运行配置。
// 业务配置（渠道、商户、商品名映射、订单有效期等）保存在数据库中，由管理后台维护。
type Config struct {
	ListenAddr        string
	DataDir           string
	PathPrefix        string
	BaseURL           string
	AdminUsername     string
	AdminPassword     string
	RateLimitPerMin   int
	ReconcileInterval time.Duration
	SweepInterval     time.Duration
	BootstrapPID      string
	BootstrapKey      string
	BootstrapName     string
}

func envText(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s 必须是整数: %q", key, raw)
	}
	return n, nil
}

func LoadConfig() (*Config, error) {
	prefix := strings.TrimSpace(os.Getenv("PATH_PREFIX"))
	if prefix != "" {
		if strings.ContainsAny(prefix, "?# \t\r\n") {
			return nil, errors.New("PATH_PREFIX 不能包含空白、? 或 #")
		}
		if !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}
		prefix = strings.TrimRight(prefix, "/")
	}

	listen := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if listen == "" {
		if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
			listen = ":" + port
		} else {
			listen = "127.0.0.1:9220"
		}
	}

	rate, err := envInt("RATE_LIMIT_PER_MINUTE", 120)
	if err != nil {
		return nil, err
	}
	if rate < 0 {
		return nil, errors.New("RATE_LIMIT_PER_MINUTE 不能为负数")
	}
	reconcile, err := envInt("RECONCILE_INTERVAL_SECONDS", 30)
	if err != nil {
		return nil, err
	}
	if reconcile < 5 {
		reconcile = 5
	}
	sweep, err := envInt("SWEEP_INTERVAL_SECONDS", 15)
	if err != nil {
		return nil, err
	}
	if sweep < 1 {
		sweep = 1
	}

	cfg := &Config{
		ListenAddr:        listen,
		DataDir:           envText("DATA_DIR", "./data"),
		PathPrefix:        prefix,
		BaseURL:           strings.TrimRight(envText("BASE_URL", ""), "/"),
		AdminUsername:     envText("ADMIN_USERNAME", "admin"),
		AdminPassword:     os.Getenv("ADMIN_PASSWORD"),
		RateLimitPerMin:   rate,
		ReconcileInterval: time.Duration(reconcile) * time.Second,
		SweepInterval:     time.Duration(sweep) * time.Second,
		BootstrapPID:      envText("EPAY_PID", "1000"),
		BootstrapKey:      strings.TrimSpace(os.Getenv("EPAY_KEY")),
		BootstrapName:     envText("EPAY_NAME", "默认商户"),
	}
	return cfg, nil
}

// Path 给站内根相对路径补上 PATH_PREFIX，用于模板链接与跳转。
func (c *Config) Path(p string) string {
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if c.PathPrefix == "" {
		return p
	}
	if p == "/" {
		return c.PathPrefix + "/"
	}
	return c.PathPrefix + p
}

func (c *Config) CookiePath() string {
	if c.PathPrefix == "" {
		return "/"
	}
	return c.PathPrefix + "/"
}
