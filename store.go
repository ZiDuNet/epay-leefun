package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("记录不存在")

type Store struct {
	db *sql.DB
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_users (
	username TEXT PRIMARY KEY,
	password_hash TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS merchants (
	pid TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	secret TEXT NOT NULL,
	sign_type TEXT NOT NULL DEFAULT 'md5',
	rsa_public_key TEXT NOT NULL DEFAULT '',
	rsa_private_key TEXT NOT NULL DEFAULT '',
	allowed_domains TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	allowed_types TEXT NOT NULL DEFAULT '*',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS channels (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	code TEXT NOT NULL DEFAULT '',
	kind TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	priority INTEGER NOT NULL DEFAULT 100,
	pay_types TEXT NOT NULL DEFAULT '',
	config TEXT NOT NULL DEFAULT '{}',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS name_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	merchant_pid TEXT NOT NULL DEFAULT '',
	label TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL,
	match_type TEXT NOT NULL DEFAULT 'contains',
	target TEXT NOT NULL,
	scope TEXT NOT NULL DEFAULT 'all',
	priority INTEGER NOT NULL DEFAULT 100,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
	trade_no TEXT PRIMARY KEY,
	out_trade_no TEXT NOT NULL,
	pid TEXT NOT NULL,
	type TEXT NOT NULL,
	name TEXT NOT NULL,
	amount_fen INTEGER NOT NULL,
	status TEXT NOT NULL,
	channel_id TEXT NOT NULL DEFAULT '',
	channel_name TEXT NOT NULL DEFAULT '',
	channel_kind TEXT NOT NULL DEFAULT '',
	channel_name_used TEXT NOT NULL DEFAULT '',
	mode TEXT NOT NULL DEFAULT '',
	code_url TEXT NOT NULL DEFAULT '',
	pay_url TEXT NOT NULL DEFAULT '',
	upstream_trade_no TEXT NOT NULL DEFAULT '',
	notify_url TEXT NOT NULL DEFAULT '',
	return_url TEXT NOT NULL DEFAULT '',
	client_ip TEXT NOT NULL DEFAULT '',
	device TEXT NOT NULL DEFAULT '',
	pay_scene TEXT NOT NULL DEFAULT '',
	open_id TEXT NOT NULL DEFAULT '',
	prepay_id TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT 'epay',
	paid_by TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	late INTEGER NOT NULL DEFAULT 0,
	notify_tries INTEGER NOT NULL DEFAULT 0,
	notify_ok INTEGER NOT NULL DEFAULT 0,
	notify_err TEXT NOT NULL DEFAULT '',
	notify_at INTEGER NOT NULL DEFAULT 0,
	next_notify_at INTEGER NOT NULL DEFAULT 0,
	notify_locked_until INTEGER NOT NULL DEFAULT 0,
	last_query_at INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	expire_at INTEGER NOT NULL,
	paid_at INTEGER NOT NULL DEFAULT 0,
	closed_at INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_orders_pid_out ON orders(pid, out_trade_no, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_pending_out ON orders(pid, out_trade_no) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_orders_status_created ON orders(status, created_at);
CREATE INDEX IF NOT EXISTS idx_orders_channel ON orders(channel_id);
CREATE INDEX IF NOT EXISTS idx_orders_paid_at ON orders(paid_at);
CREATE INDEX IF NOT EXISTS idx_orders_created_at ON orders(created_at);
CREATE TABLE IF NOT EXISTS order_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	trade_no TEXT NOT NULL,
	kind TEXT NOT NULL,
	message TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_order_events_trade ON order_events(trade_no, id);
`

func OpenStore(dataDir string) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("DATA_DIR 不能为空")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建数据目录失败: %w", err)
	}
	_ = os.Chmod(dataDir, 0o700)
	dbPath := filepath.Join(dataDir, "epay.db")
	dsn := "file:" + filepath.ToSlash(dbPath) +
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开数据库失败: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("连接数据库失败: %w", err)
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("初始化数据库结构失败: %w", err)
	}
	for _, col := range []struct{ name, ddl string }{
		{"pay_scene", "pay_scene TEXT NOT NULL DEFAULT ''"},
		{"open_id", "open_id TEXT NOT NULL DEFAULT ''"},
		{"prepay_id", "prepay_id TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureSQLiteColumn(db, "orders", col.name, col.ddl); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("迁移订单表字段 %s 失败: %w", col.name, err)
		}
	}
	for _, col := range []struct{ name, ddl string }{
		{"sign_type", "sign_type TEXT NOT NULL DEFAULT 'md5'"},
		{"rsa_public_key", "rsa_public_key TEXT NOT NULL DEFAULT ''"},
		{"rsa_private_key", "rsa_private_key TEXT NOT NULL DEFAULT ''"},
		{"allowed_domains", "allowed_domains TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureSQLiteColumn(db, "merchants", col.name, col.ddl); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("迁移商户表字段 %s 失败: %w", col.name, err)
		}
	}
	if err := ensureSQLiteColumn(db, "name_rules", "merchant_pid", "merchant_pid TEXT NOT NULL DEFAULT ''"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("迁移商品名映射字段 merchant_pid 失败: %w", err)
	}
	if err := ensureSQLiteColumn(db, "channels", "code", "code TEXT NOT NULL DEFAULT ''"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("迁移渠道表字段 code 失败: %w", err)
	}
	// 兼容旧数据库：历史全局映射规则归属到最早的商户，避免升级后规则失效。
	if _, err := db.Exec(`UPDATE name_rules SET merchant_pid = (
		SELECT pid FROM merchants ORDER BY created_at ASC, pid ASC LIMIT 1
	) WHERE TRIM(merchant_pid) = '' AND EXISTS (SELECT 1 FROM merchants)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("迁移历史商品名映射失败: %w", err)
	}
	_ = os.Chmod(dbPath, 0o600)
	return &Store{db: db}, nil
}

func ensureSQLiteColumn(db *sql.DB, table, column, ddl string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_ = rows.Close()
	if found {
		return nil
	}
	_, err = db.Exec("ALTER TABLE " + table + " ADD COLUMN " + ddl)
	return err
}

func (s *Store) Close() error {
	return s.db.Close()
}

// ---------- 设置 ----------

func defaultSettings() Settings {
	return Settings{
		SiteName:         "EPay 聚合支付",
		BaseURL:          "",
		OrderTTLMinutes:  30,
		AutoClose:        true,
		MinAmount:        "0.01",
		DefaultOrderName: "商品订单",
	}
}

func (s *Store) GetSettings(ctx context.Context) (Settings, error) {
	settings := defaultSettings()
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return settings, err
	}
	defer rows.Close()
	vals := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			continue
		}
		vals[k] = v
	}
	if err := rows.Err(); err != nil {
		return settings, err
	}
	if v := strings.TrimSpace(vals["site_name"]); v != "" {
		settings.SiteName = v
	}
	if v, ok := vals["base_url"]; ok {
		settings.BaseURL = strings.TrimRight(strings.TrimSpace(v), "/")
	}
	if v := vals["order_ttl_minutes"]; v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n >= 1 && n <= 1440 {
			settings.OrderTTLMinutes = n
		}
	}
	if v, ok := vals["auto_close"]; ok {
		settings.AutoClose = v != "0" && !strings.EqualFold(v, "false")
	}
	if v := vals["min_amount"]; v != "" {
		if fen, err := ParseAmountToFen(v); err == nil {
			settings.MinAmount = FenToYuan(fen)
		}
	}
	if v := strings.TrimSpace(vals["default_order_name"]); v != "" {
		settings.DefaultOrderName = v
	}
	settings.AdminFrameAncestors = strings.Join(strings.Fields(vals["admin_frame_ancestors"]), " ")
	settings.PlatformRSAPrivateKey = vals["platform_rsa_private_key"]
	return settings, nil
}

func (s *Store) SetSettingIfEmpty(ctx context.Context, key, value string) error {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE TRIM(settings.value) = ''`,
		key, value)
	return err
}

func (s *Store) SaveSettings(ctx context.Context, st Settings) error {
	vals := map[string]string{
		"site_name":             st.SiteName,
		"base_url":              st.BaseURL,
		"order_ttl_minutes":     fmt.Sprintf("%d", st.OrderTTLMinutes),
		"auto_close":            boolToIntString(st.AutoClose),
		"min_amount":            st.MinAmount,
		"default_order_name":    st.DefaultOrderName,
		"admin_frame_ancestors": st.AdminFrameAncestors,
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for k, v := range vals {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		key, value)
	return err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func boolToIntString(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// ---------- 管理员 ----------

func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&n)
	return n, err
}

func (s *Store) GetAdminHash(ctx context.Context, username string) (string, bool, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM admin_users WHERE username=?`, username).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return hash, true, nil
}

func (s *Store) SetAdminPassword(ctx context.Context, username, hash string, now int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO admin_users(username, password_hash, created_at, updated_at) VALUES(?, ?, ?, ?)
		 ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, updated_at=excluded.updated_at`,
		username, hash, now, now)
	return err
}

// ---------- 商户 ----------

func scanMerchant(sc interface{ Scan(...any) error }) (*Merchant, error) {
	var m Merchant
	var enabled int
	if err := sc.Scan(&m.PID, &m.Name, &m.Secret, &m.SignType, &m.RSAPublicKey, &m.RSAPrivateKey, &m.AllowedDomains, &enabled, &m.AllowedTypes, &m.CreatedAt, &m.UpdatedAt); err != nil {
		return nil, err
	}
	m.Enabled = enabled != 0
	if strings.TrimSpace(m.SignType) == "" {
		m.SignType = "md5"
	}
	return &m, nil
}

const merchantColumns = `pid, name, secret, sign_type, rsa_public_key, rsa_private_key, allowed_domains, enabled, allowed_types, created_at, updated_at`

func (s *Store) GetMerchant(ctx context.Context, pid string) (*Merchant, error) {
	m, err := scanMerchant(s.db.QueryRowContext(ctx, `SELECT `+merchantColumns+` FROM merchants WHERE pid=?`, pid))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return m, err
}

func (s *Store) ListMerchants(ctx context.Context) ([]Merchant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+merchantColumns+` FROM merchants ORDER BY created_at ASC, pid ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Merchant
	for rows.Next() {
		m, err := scanMerchant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

func (s *Store) SaveMerchant(ctx context.Context, m Merchant, create bool) error {
	if strings.TrimSpace(m.SignType) == "" {
		m.SignType = "md5"
	}
	if create {
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO merchants(pid, name, secret, sign_type, rsa_public_key, rsa_private_key, allowed_domains, enabled, allowed_types, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			m.PID, m.Name, m.Secret, m.SignType, m.RSAPublicKey, m.RSAPrivateKey, m.AllowedDomains, boolToInt(m.Enabled), m.AllowedTypes, m.CreatedAt, m.UpdatedAt)
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE merchants SET name=?, secret=?, sign_type=?, rsa_public_key=?, rsa_private_key=?, allowed_domains=?, enabled=?, allowed_types=?, updated_at=? WHERE pid=?`,
		m.Name, m.Secret, m.SignType, m.RSAPublicKey, m.RSAPrivateKey, m.AllowedDomains, boolToInt(m.Enabled), m.AllowedTypes, m.UpdatedAt, m.PID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetMerchantEnabled(ctx context.Context, pid string, enabled bool, now int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE merchants SET enabled=?, updated_at=? WHERE pid=?`, boolToInt(enabled), now, pid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteMerchant(ctx context.Context, pid string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM merchants WHERE pid=?`, pid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CountOrdersByPID(ctx context.Context, pid string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM orders WHERE pid=?`, pid).Scan(&n)
	return n, err
}

// ---------- 渠道 ----------

const channelColumns = `id, name, code, kind, enabled, priority, pay_types, config, created_at, updated_at`

func scanChannel(sc interface{ Scan(...any) error }) (*Channel, error) {
	var ch Channel
	var enabled int
	var cfgRaw string
	if err := sc.Scan(&ch.ID, &ch.Name, &ch.Code, &ch.Kind, &enabled, &ch.Priority, &ch.PayTypes, &cfgRaw, &ch.CreatedAt, &ch.UpdatedAt); err != nil {
		return nil, err
	}
	cfg, err := ParseChannelConfig(cfgRaw)
	if err != nil {
		return nil, fmt.Errorf("渠道 %s 配置损坏: %w", ch.ID, err)
	}
	ch.Enabled = enabled != 0
	ch.Config = cfg
	return &ch, nil
}

func (s *Store) ListChannels(ctx context.Context) ([]Channel, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+channelColumns+` FROM channels ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Channel
	for rows.Next() {
		ch, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ch)
	}
	return out, rows.Err()
}

func (s *Store) GetChannel(ctx context.Context, id string) (*Channel, error) {
	ch, err := scanChannel(s.db.QueryRowContext(ctx, `SELECT `+channelColumns+` FROM channels WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return ch, err
}

func (s *Store) SaveChannel(ctx context.Context, ch Channel, create bool) error {
	cfgRaw, err := ch.Config.JSON()
	if err != nil {
		return err
	}
	if create {
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO channels(id, name, code, kind, enabled, priority, pay_types, config, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ch.ID, ch.Name, ch.Code, ch.Kind, boolToInt(ch.Enabled), ch.Priority, ch.PayTypes, cfgRaw, ch.CreatedAt, ch.UpdatedAt)
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE channels SET name=?, code=?, enabled=?, priority=?, pay_types=?, config=?, updated_at=? WHERE id=?`,
		ch.Name, ch.Code, boolToInt(ch.Enabled), ch.Priority, ch.PayTypes, cfgRaw, ch.UpdatedAt, ch.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetChannelEnabled(ctx context.Context, id string, enabled bool, now int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE channels SET enabled=?, updated_at=? WHERE id=?`, boolToInt(enabled), now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteChannel(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM channels WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CountOrdersByChannel(ctx context.Context, id string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM orders WHERE channel_id=?`, id).Scan(&n)
	return n, err
}

// ---------- 商品名映射 ----------

const ruleColumns = `id, merchant_pid, label, source, match_type, target, scope, priority, enabled, created_at, updated_at`

func scanRule(sc interface{ Scan(...any) error }) (*NameRule, error) {
	var r NameRule
	var enabled int
	if err := sc.Scan(&r.ID, &r.MerchantPID, &r.Label, &r.Source, &r.MatchType, &r.Target, &r.Scope, &r.Priority, &enabled, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	r.Enabled = enabled != 0
	return &r, nil
}

func (s *Store) ListNameRules(ctx context.Context) ([]NameRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ruleColumns+` FROM name_rules ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NameRule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (s *Store) GetNameRule(ctx context.Context, id int64) (*NameRule, error) {
	r, err := scanRule(s.db.QueryRowContext(ctx, `SELECT `+ruleColumns+` FROM name_rules WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

func (s *Store) CreateNameRule(ctx context.Context, r *NameRule) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO name_rules(merchant_pid, label, source, match_type, target, scope, priority, enabled, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.MerchantPID, r.Label, r.Source, r.MatchType, r.Target, r.Scope, r.Priority, boolToInt(r.Enabled), r.CreatedAt, r.UpdatedAt)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	r.ID = id
	return nil
}

func (s *Store) UpdateNameRule(ctx context.Context, r *NameRule) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE name_rules SET merchant_pid=?, label=?, source=?, match_type=?, target=?, scope=?, priority=?, enabled=?, updated_at=? WHERE id=?`,
		r.MerchantPID, r.Label, r.Source, r.MatchType, r.Target, r.Scope, r.Priority, boolToInt(r.Enabled), r.UpdatedAt, r.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetNameRuleEnabled(ctx context.Context, id int64, enabled bool, now int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE name_rules SET enabled=?, updated_at=? WHERE id=?`, boolToInt(enabled), now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteNameRule(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM name_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- 订单 ----------

const orderColumns = `trade_no, out_trade_no, pid, type, name, amount_fen, status,
	channel_id, channel_name, channel_kind, channel_name_used, mode, code_url, pay_url,
	upstream_trade_no, notify_url, return_url, client_ip, device, pay_scene, open_id, prepay_id,
	source, paid_by, last_error,
	late, notify_tries, notify_ok, notify_err, notify_at, next_notify_at, notify_locked_until,
	last_query_at, created_at, expire_at, paid_at, closed_at, updated_at`

func scanOrder(sc interface{ Scan(...any) error }) (*Order, error) {
	var o Order
	var late, notifyOK int
	err := sc.Scan(
		&o.TradeNo, &o.OutTradeNo, &o.PID, &o.Type, &o.Name, &o.AmountFen, &o.Status,
		&o.ChannelID, &o.ChannelName, &o.ChannelKind, &o.ChannelNameUsed, &o.Mode,
		&o.CodeURL, &o.PayURL, &o.UpstreamTradeNo, &o.NotifyURL, &o.ReturnURL,
		&o.ClientIP, &o.Device, &o.PayScene, &o.OpenID, &o.PrepayID,
		&o.Source, &o.PaidBy, &o.LastError,
		&late, &o.NotifyTries, &notifyOK, &o.NotifyErr, &o.NotifyAt, &o.NextNotifyAt,
		&o.NotifyLockedTill, &o.LastQueryAt, &o.CreatedAt, &o.ExpireAt, &o.PaidAt,
		&o.ClosedAt, &o.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	o.Late = late != 0
	o.NotifyOK = notifyOK != 0
	return &o, nil
}

func (s *Store) InsertOrder(ctx context.Context, o *Order) error {
	colCount := strings.Count(orderColumns, ",") + 1
	placeholders := strings.TrimSuffix(strings.Repeat("?,", colCount), ",")
	_, err := s.db.ExecContext(ctx, `INSERT INTO orders(`+orderColumns+`) VALUES(`+placeholders+`)`,
		o.TradeNo, o.OutTradeNo, o.PID, o.Type, o.Name, o.AmountFen, o.Status,
		o.ChannelID, o.ChannelName, o.ChannelKind, o.ChannelNameUsed, o.Mode,
		o.CodeURL, o.PayURL, o.UpstreamTradeNo, o.NotifyURL, o.ReturnURL,
		o.ClientIP, o.Device, o.PayScene, o.OpenID, o.PrepayID,
		o.Source, o.PaidBy, o.LastError,
		boolToInt(o.Late), o.NotifyTries, boolToInt(o.NotifyOK), o.NotifyErr, o.NotifyAt,
		o.NextNotifyAt, o.NotifyLockedTill, o.LastQueryAt, o.CreatedAt, o.ExpireAt,
		o.PaidAt, o.ClosedAt, o.UpdatedAt)
	return err
}

func (s *Store) GetOrderByTradeNo(ctx context.Context, tradeNo string) (*Order, error) {
	o, err := scanOrder(s.db.QueryRowContext(ctx, `SELECT `+orderColumns+` FROM orders WHERE trade_no=?`, tradeNo))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return o, err
}

// GetLatestOrderByOut 返回某商户单号最新创建的订单。
func (s *Store) GetLatestOrderByOut(ctx context.Context, pid, outTradeNo string) (*Order, error) {
	o, err := scanOrder(s.db.QueryRowContext(ctx,
		`SELECT `+orderColumns+` FROM orders WHERE pid=? AND out_trade_no=? ORDER BY created_at DESC, rowid DESC LIMIT 1`,
		pid, outTradeNo))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return o, err
}

type OrderFilter struct {
	Keyword   string
	Status    string
	Type      string
	ChannelID string
	Page      int
	Size      int
}

func (s *Store) ListOrders(ctx context.Context, f OrderFilter) ([]Order, int, error) {
	where := []string{"1=1"}
	var args []any
	if kw := strings.TrimSpace(f.Keyword); kw != "" {
		like := "%" + escapeLike(kw) + "%"
		where = append(where, `(trade_no LIKE ? ESCAPE '\' OR out_trade_no LIKE ? ESCAPE '\' OR name LIKE ? ESCAPE '\' OR channel_name_used LIKE ? ESCAPE '\' OR upstream_trade_no LIKE ? ESCAPE '\' OR pid LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like, like, like)
	}
	switch f.Status {
	case StatusPending, StatusPaid, StatusClosed:
		where = append(where, "status=?")
		args = append(args, f.Status)
	}
	if t := strings.TrimSpace(f.Type); t != "" {
		where = append(where, "type=?")
		args = append(args, t)
	}
	if ch := strings.TrimSpace(f.ChannelID); ch != "" {
		where = append(where, "channel_id=?")
		args = append(args, ch)
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM orders WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	size := f.Size
	if size <= 0 {
		size = 50
	}
	if size > 200 {
		size = 200
	}
	page := f.Page
	if page < 1 {
		page = 1
	}
	queryArgs := append(append([]any{}, args...), size, (page-1)*size)
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+orderColumns+` FROM orders WHERE `+whereSQL+` ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Order
	for rows.Next() {
		o, err := scanOrder(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *o)
	}
	return out, total, rows.Err()
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func (s *Store) ListRecentOrders(ctx context.Context, limit int) ([]Order, error) {
	if limit <= 0 {
		limit = 8
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+orderColumns+` FROM orders ORDER BY created_at DESC, rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Order
	for rows.Next() {
		o, err := scanOrder(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

func (s *Store) SetOrderDispatch(ctx context.Context, o *Order, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE orders SET
		channel_id=?, channel_name=?, channel_kind=?, channel_name_used=?, mode=?, code_url=?, pay_url=?,
		upstream_trade_no=?, pay_scene=?, open_id=?, prepay_id=?, last_error='', updated_at=?
		WHERE trade_no=? AND status='pending'`,
		o.ChannelID, o.ChannelName, o.ChannelKind, o.ChannelNameUsed, o.Mode, o.CodeURL, o.PayURL,
		o.UpstreamTradeNo, o.PayScene, o.OpenID, o.PrepayID, now, o.TradeNo)
	return err
}

func (s *Store) SetOrderOpenID(ctx context.Context, tradeNo, openID string, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE orders SET open_id=?, updated_at=? WHERE trade_no=? AND status='pending'`,
		openID, now, tradeNo)
	return err
}

func (s *Store) SetOrderLastError(ctx context.Context, tradeNo, msg string, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE orders SET last_error=?, updated_at=? WHERE trade_no=? AND status='pending'`,
		TruncateRunes(msg, 500), now, tradeNo)
	return err
}

// MarkOrderPaid 原子把订单从未支付置为已支付；重复调用返回 changed=false。
func (s *Store) MarkOrderPaid(ctx context.Context, tradeNo, upstreamNo, paidBy string, now int64) (*Order, bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE orders SET
		late = CASE WHEN status='closed' THEN 1 ELSE late END,
		status='paid',
		paid_at=?,
		upstream_trade_no = CASE WHEN ?<>'' THEN ? ELSE upstream_trade_no END,
		paid_by=?,
		notify_tries=0,
		notify_ok = CASE WHEN TRIM(notify_url)='' THEN 1 ELSE 0 END,
		notify_err='',
		notify_at=0,
		next_notify_at=?,
		notify_locked_until=0,
		updated_at=?
		WHERE trade_no=? AND status<>'paid'`,
		now, upstreamNo, upstreamNo, paidBy, now, now, tradeNo)
	if err != nil {
		return nil, false, err
	}
	n, _ := res.RowsAffected()
	o, err := s.GetOrderByTradeNo(ctx, tradeNo)
	if err != nil {
		return nil, false, err
	}
	return o, n > 0, nil
}

func (s *Store) CloseOrderPending(ctx context.Context, tradeNo string, now int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE orders SET status='closed', closed_at=?, updated_at=? WHERE trade_no=? AND status='pending'`,
		now, now, tradeNo)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ExpireOrders 把到期的待支付订单原子置为已关闭，返回本次关闭的订单。
func (s *Store) ExpireOrders(ctx context.Context, now int64, limit int) ([]Order, error) {
	if limit <= 0 {
		limit = 50
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx,
		`SELECT `+orderColumns+` FROM orders WHERE status='pending' AND expire_at>0 AND expire_at<=? ORDER BY expire_at ASC LIMIT ?`,
		now, limit)
	if err != nil {
		return nil, err
	}
	var candidates []Order
	for rows.Next() {
		o, err := scanOrder(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		candidates = append(candidates, *o)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var closed []Order
	for i := range candidates {
		res, err := tx.ExecContext(ctx,
			`UPDATE orders SET status='closed', closed_at=?, updated_at=? WHERE trade_no=? AND status='pending'`,
			now, now, candidates[i].TradeNo)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			candidates[i].Status = StatusClosed
			candidates[i].ClosedAt = now
			candidates[i].UpdatedAt = now
			closed = append(closed, candidates[i])
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return closed, nil
}

func (s *Store) ListPendingForReconcile(ctx context.Context, now, staleBefore int64, limit int) ([]Order, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+orderColumns+` FROM orders
		WHERE status='pending' AND channel_id<>'' AND mode<>'' AND expire_at>? AND last_query_at<=?
		ORDER BY created_at DESC LIMIT ?`, now, staleBefore, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Order
	for rows.Next() {
		o, err := scanOrder(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

func (s *Store) TouchOrderQuery(ctx context.Context, tradeNo string, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE orders SET last_query_at=? WHERE trade_no=?`, now, tradeNo)
	return err
}

// ---------- 商户回调队列 ----------

func (s *Store) ResetNotify(ctx context.Context, tradeNo string, now int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE orders SET
		notify_ok=0, notify_tries=0, notify_err='', notify_at=0, next_notify_at=?, notify_locked_until=0, updated_at=?
		WHERE trade_no=? AND status='paid' AND TRIM(notify_url)<>''`, now, now, tradeNo)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) ClaimNotify(ctx context.Context, tradeNo string, now, until int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE orders SET notify_locked_until=?
		WHERE trade_no=? AND status='paid' AND notify_ok=0 AND TRIM(notify_url)<>''
		  AND next_notify_at<=? AND notify_locked_until<=?`, until, tradeNo, now, now)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) FinishNotify(ctx context.Context, tradeNo string, ok bool, errMsg string, nextAt, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE orders SET
		notify_tries=notify_tries+1, notify_at=?, notify_ok=?, notify_err=?, next_notify_at=?,
		notify_locked_until=0, updated_at=?
		WHERE trade_no=?`,
		now, boolToInt(ok), TruncateRunes(errMsg, 500), nextAt, now, tradeNo)
	return err
}

func (s *Store) ListDueNotifications(ctx context.Context, now int64, limit int) ([]Order, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+orderColumns+` FROM orders
		WHERE status='paid' AND notify_ok=0 AND TRIM(notify_url)<>''
		  AND next_notify_at<=? AND notify_locked_until<=?
		ORDER BY next_notify_at ASC LIMIT ?`, now, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Order
	for rows.Next() {
		o, err := scanOrder(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

// ---------- 订单事件 ----------

func (s *Store) AddOrderEvent(ctx context.Context, tradeNo, kind, message, detail string, now int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO order_events(trade_no, kind, message, detail, created_at) VALUES(?, ?, ?, ?, ?)`,
		tradeNo, kind, TruncateRunes(message, 200), TruncateRunes(detail, 3000), now)
	return err
}

func (s *Store) ListOrderEvents(ctx context.Context, tradeNo string, limit int) ([]OrderEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, trade_no, kind, message, detail, created_at FROM order_events WHERE trade_no=? ORDER BY id DESC LIMIT ?`,
		tradeNo, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []OrderEvent
	for rows.Next() {
		var e OrderEvent
		if err := rows.Scan(&e.ID, &e.TradeNo, &e.Kind, &e.Message, &e.Detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	return events, nil
}

// ---------- 统计 ----------

type DashboardStats struct {
	TotalOrders      int
	TodayOrders      int
	TotalPaid        int
	TodayPaid        int
	TodayClosed      int
	Pending          int
	NotifyFailed     int
	TotalAmountFen   int64
	TodayAmountFen   int64
	TodayPaidFen     int64
	PendingAmountFen int64
	TotalPaidFen     int64
	SuccessRate      float64
}

type TrendDay struct {
	Date        string
	Label       string
	Count       int
	Paid        int
	Closed      int
	TotalFen    int64
	PaidFen     int64
	TotalHeight int
	PaidHeight  int
}

func (s *Store) LoadDashboard(ctx context.Context, now time.Time) (DashboardStats, []TrendDay, error) {
	var st DashboardStats
	loc := now.Location()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	dayStartUnix := dayStart.Unix()
	err := s.db.QueryRowContext(ctx, `SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN created_at>=? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='paid' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='paid' AND paid_at>=? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='closed' AND closed_at>=? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='paid' AND notify_ok=0 AND TRIM(notify_url)<>'' AND notify_tries>0 THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN created_at>=? THEN amount_fen ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='paid' AND paid_at>=? THEN amount_fen ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='pending' THEN amount_fen ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='paid' THEN amount_fen ELSE 0 END),0)
		FROM orders`,
		dayStartUnix, dayStartUnix, dayStartUnix, dayStartUnix, dayStartUnix,
	).Scan(&st.TotalOrders, &st.TodayOrders, &st.TotalPaid, &st.TodayPaid, &st.TodayClosed,
		&st.Pending, &st.NotifyFailed, &st.TodayAmountFen, &st.TodayPaidFen,
		&st.PendingAmountFen, &st.TotalPaidFen)
	if err != nil {
		return st, nil, err
	}
	if st.TotalOrders > 0 {
		st.SuccessRate = float64(st.TotalPaid) / float64(st.TotalOrders) * 100
	}

	days := make([]TrendDay, 7)
	dayIndex := make(map[string]int, 7)
	for i := 0; i < 7; i++ {
		d := dayStart.AddDate(0, 0, -6+i)
		key := d.Format("2006-01-02")
		days[i] = TrendDay{Date: key, Label: d.Format("01-02")}
		dayIndex[key] = i
	}
	start7 := dayStart.AddDate(0, 0, -6).Unix()
	rows, err := s.db.QueryContext(ctx, `SELECT
		strftime('%Y-%m-%d', created_at, 'unixepoch', 'localtime') AS d,
		COUNT(*),
		COALESCE(SUM(CASE WHEN status='paid' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='closed' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(amount_fen),0),
		COALESCE(SUM(CASE WHEN status='paid' THEN amount_fen ELSE 0 END),0)
		FROM orders WHERE created_at>=? GROUP BY d`, start7)
	if err != nil {
		return st, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var date string
		var count, paid, closed int
		var totalFen, paidFen int64
		if err := rows.Scan(&date, &count, &paid, &closed, &totalFen, &paidFen); err != nil {
			return st, nil, err
		}
		if idx, ok := dayIndex[date]; ok {
			days[idx].Count = count
			days[idx].Paid = paid
			days[idx].Closed = closed
			days[idx].TotalFen = totalFen
			days[idx].PaidFen = paidFen
		}
	}
	if err := rows.Err(); err != nil {
		return st, nil, err
	}
	var maxTotal int64
	for _, d := range days {
		if d.TotalFen > maxTotal {
			maxTotal = d.TotalFen
		}
	}
	for i := range days {
		if maxTotal > 0 && days[i].TotalFen > 0 {
			days[i].TotalHeight = int(float64(days[i].TotalFen) / float64(maxTotal) * 100)
			if days[i].TotalHeight < 4 {
				days[i].TotalHeight = 4
			}
			days[i].PaidHeight = int(float64(days[i].PaidFen) / float64(maxTotal) * 100)
			if days[i].PaidHeight > days[i].TotalHeight {
				days[i].PaidHeight = days[i].TotalHeight
			}
		}
	}
	return st, days, nil
}

func (s *Store) CountEnabledChannels(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM channels WHERE enabled=1`).Scan(&n)
	return n, err
}

func (s *Store) CountEnabledMerchants(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM merchants WHERE enabled=1`).Scan(&n)
	return n, err
}
