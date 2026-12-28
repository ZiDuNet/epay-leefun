package main

import (
	"encoding/hex"
	"testing"
)

func TestEpaySignKnownVector(t *testing.T) {
	params := map[string]string{
		"pid": "1000", "type": "wxpay", "out_trade_no": "A1", "name": "测试",
		"money": "1.00", "notify_url": "https://m.example/notify", "sign_type": "MD5",
		"empty": "", "sign": "ignored",
	}
	const want = "4c3d5bfdd47e880bb10c8f28f426a8ba"
	if got := EpaySign(params, "secret"); got != want {
		t.Fatalf("EpaySign = %s, want %s", got, want)
	}
	params["sign"] = want
	if !EpayVerify(params, "secret") {
		t.Fatal("EpayVerify should accept valid signature")
	}
	params["sign"] = "4C3D5BFDD47E880BB10C8F28F426A8BA"
	if !EpayVerify(params, "secret") {
		t.Fatal("EpayVerify should accept uppercase signature")
	}
	params["sign"] = want
	params["money"] = "1.01"
	if EpayVerify(params, "secret") {
		t.Fatal("EpayVerify should reject tampered params")
	}
	if EpayVerify(params, "wrong-key") {
		t.Fatal("EpayVerify should reject wrong key")
	}
	params["sign"] = ""
	if EpayVerify(params, "secret") {
		t.Fatal("EpayVerify should reject empty signature")
	}
}

func TestPBKDF2KnownVector(t *testing.T) {
	got := pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32)
	const want = "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if hex.EncodeToString(got) != want {
		t.Fatalf("pbkdf2SHA256 = %x, want %s", got, want)
	}
}

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := HashPassword("S3cret-pass!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword(hash, "S3cret-pass!") {
		t.Fatal("correct password should verify")
	}
	if VerifyPassword(hash, "S3cret-pass") {
		t.Fatal("wrong password should not verify")
	}
	hash2, err := HashPassword("S3cret-pass!")
	if err != nil {
		t.Fatalf("HashPassword second: %v", err)
	}
	if hash == hash2 {
		t.Fatal("hashes should use unique salts")
	}
	if VerifyPassword("broken", "x") {
		t.Fatal("malformed hash must not verify")
	}
}

func TestParseAmountToFen(t *testing.T) {
	valid := map[string]int64{
		"0.01": 1, "1": 100, "1.5": 150, "12.34": 1234, "001.20": 120,
		"999999999.99": 99999999999, " 2.00 ": 200,
	}
	for in, want := range valid {
		got, err := ParseAmountToFen(in)
		if err != nil {
			t.Fatalf("ParseAmountToFen(%q) error: %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseAmountToFen(%q) = %d, want %d", in, got, want)
		}
	}
	invalid := []string{"", "0", "0.00", "-1", "1.234", "1.", ".5", "abc", "1e3", "+1", "1,000", "1000000000"}
	for _, in := range invalid {
		if got, err := ParseAmountToFen(in); err == nil {
			t.Fatalf("ParseAmountToFen(%q) = %d, want error", in, got)
		}
	}
	if got := FenToYuan(1234); got != "12.34" {
		t.Fatalf("FenToYuan(1234) = %s", got)
	}
	if got := FenToYuan(5); got != "0.05" {
		t.Fatalf("FenToYuan(5) = %s", got)
	}
}

func TestTruncateUTF8(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"abcdef", 4, "abcd"},
		{"你好", 4, "你"},
		{"你好", 6, "你好"},
		{"ab你", 4, "ab"},
		{"商品订单", 6, "商品"},
		{"", 3, ""},
	}
	for _, c := range cases {
		if got := TruncateUTF8Bytes(c.in, c.max); got != c.want {
			t.Fatalf("TruncateUTF8Bytes(%q,%d) = %q, want %q", c.in, c.max, got, c.want)
		}
		if len(TruncateUTF8Bytes(c.in, c.max)) > c.max {
			t.Fatalf("truncate exceeded byte limit for %q", c.in)
		}
	}
}

func TestNormalizePayTypes(t *testing.T) {
	got, err := NormalizeTypeList(" WeChat, Alipay ,wxpay, qqpay ", false)
	if err != nil {
		t.Fatalf("NormalizeTypeList: %v", err)
	}
	if got != "alipay,qqpay,wxpay" {
		t.Fatalf("got %q", got)
	}
	got, err = NormalizeTypeList("alipay,*", true)
	if err != nil || got != "*" {
		t.Fatalf("wildcard got %q err %v", got, err)
	}
	if _, err := NormalizeTypeList("alipay,*", false); err == nil {
		t.Fatal("wildcard should be rejected without allowStar")
	}
	if _, err := NormalizeTypeList("", true); err == nil {
		t.Fatal("empty list should be rejected")
	}
	if _, err := NormalizeTypeList("支付宝", false); err == nil {
		t.Fatal("non-ASCII pay type should be rejected")
	}
	if got, _ := NormalizePayType("WeChat"); got != "wxpay" {
		t.Fatalf("NormalizePayType WeChat = %q", got)
	}
	if got, _ := NormalizePayType("AliPay"); got != "alipay" {
		t.Fatalf("NormalizePayType AliPay = %q", got)
	}
	if got, _ := NormalizePayType("qqpay"); got != "qqpay" {
		t.Fatalf("NormalizePayType qqpay = %q", got)
	}
	if _, err := NormalizePayType("bad type!"); err == nil {
		t.Fatal("invalid pay type should fail")
	}
}

func TestChannelSupportsType(t *testing.T) {
	wx := Channel{Kind: KindWechat}
	if !wx.SupportsType("wxpay") || wx.SupportsType("alipay") {
		t.Fatal("wechat direct should only support wxpay")
	}
	ali := Channel{Kind: KindAlipay}
	if !ali.SupportsType("alipay") || ali.SupportsType("wxpay") {
		t.Fatal("alipay direct should only support alipay")
	}
	up := Channel{Kind: KindEpay, PayTypes: "wxpay,alipay,qqpay"}
	if !up.SupportsType("qqpay") || up.SupportsType("usdt") {
		t.Fatal("upstream should support configured types only")
	}
	any := Channel{Kind: KindEpay, PayTypes: "*"}
	if !any.SupportsType("custom_pay") {
		t.Fatal("wildcard upstream should support custom types")
	}
	aliased := Channel{Kind: KindEpay, Code: "yiyun", PayTypes: "wxpay,alipay"}
	if !aliased.SupportsType("yiyun-alipay") || !aliased.SupportsType("yiyun-wxpay") ||
		aliased.SupportsType("yiyun-qqpay") || aliased.SupportsType("alipay") || aliased.SupportsType("wxpay") {
		t.Fatal("upstream alias matching failed")
	}
	if aliased.UpstreamPayType("yiyun-alipay") != "alipay" {
		t.Fatal("upstream alias should map back to raw type")
	}
	if aliased.PayTypesDisplay() != "yiyun-wxpay, yiyun-alipay" {
		t.Fatalf("aliased display = %q", aliased.PayTypesDisplay())
	}
	aliasedStar := Channel{Kind: KindEpay, Code: "yiyun", PayTypes: "*"}
	if !aliasedStar.SupportsType("yiyun-qqpay") || aliasedStar.SupportsType("qqpay") {
		t.Fatal("aliased wildcard should only accept prefixed types")
	}
}

func TestResolveProductNameRules(t *testing.T) {
	rules := []NameRule{
		{ID: 1, MerchantPID: "1000", Label: "停用规则", Source: "*", MatchType: "contains", Target: "不该命中", Scope: "all", Priority: 1, Enabled: false},
		{ID: 2, MerchantPID: "1000", Label: "通用 TUC", Source: "tuc", MatchType: "contains", Target: "AI 服务费 ¥{money}", Scope: "all", Priority: 20, Enabled: true},
		{ID: 3, MerchantPID: "1000", Label: "微信兜底", Source: "*", MatchType: "contains", Target: "微信-{name}", Scope: KindWechat, Priority: 15, Enabled: true},
		{ID: 4, MerchantPID: "1000", Label: "指定渠道", Source: "TUC1", MatchType: "contains", Target: "渠道专属-{name}-{trade_no}", Scope: "channel:ch_a", Priority: 5, Enabled: true},
		{ID: 5, MerchantPID: "1000", Label: "精确", Source: "VIP", MatchType: "exact", Target: "VIP 会员", Scope: KindAlipay, Priority: 10, Enabled: true},
		{ID: 6, MerchantPID: "1000", Label: "正则", Source: `^PKG-\d+$`, MatchType: "regex", Target: "套餐 {name}", Scope: KindAlipay, Priority: 12, Enabled: true},
		{ID: 7, MerchantPID: "2000", Label: "其他商户", Source: "*", MatchType: "contains", Target: "不该跨商户", Scope: "all", Priority: 0, Enabled: true},
	}
	check := func(orig, kind, chID, trade, money, fallback, want string, wantRule int64) {
		t.Helper()
		res := ResolveProductName(rules, testMerchantPID, orig, kind, chID, trade, money, fallback)
		if res.Name != want {
			t.Fatalf("Resolve(%q,%s,%s) = %q, want %q", orig, kind, chID, res.Name, want)
		}
		var gotID int64
		if res.Rule != nil {
			gotID = res.Rule.ID
		}
		if gotID != wantRule {
			t.Fatalf("Resolve(%q,%s,%s) rule = %d, want %d", orig, kind, chID, gotID, wantRule)
		}
	}
	check("TUC1", KindWechat, "ch_b", "E1", "12.34", "默认", "微信-TUC1", 3)
	check("TUC1", KindAlipay, "ch_b", "E1", "12.34", "默认", "AI 服务费 ¥12.34", 2)
	check("TUC1", KindEpay, "ch_a", "E1", "12.34", "默认", "渠道专属-TUC1-E1", 4)
	check("tuc100", KindEpay, "ch_other", "E1", "6.00", "默认", "AI 服务费 ¥6.00", 2)
	check("something", KindWechat, "ch_b", "E1", "1.00", "默认", "微信-something", 3)
	check("something", KindEpay, "ch_b", "E1", "1.00", "默认商品", "something", 0)
	check("", KindEpay, "ch_b", "E1", "1.00", "默认商品", "默认商品", 0)
	check("", KindWechat, "ch_b", "E1", "1.00", "默认商品", "微信-", 3) // 规则先于兜底默认名
	check("VIP", KindAlipay, "x", "E1", "1.00", "默认", "VIP 会员", 5)
	check("package", KindAlipay, "x", "E1", "1.00", "默认", "package", 0)
	check("PKG-123", KindAlipay, "x", "E1", "1.00", "默认", "套餐 PKG-123", 6)
	check("PKG-123", KindWechat, "x", "E1", "1.00", "默认", "微信-PKG-123", 3)
	check("TUC9", KindEpay, "ch_b", "E1", "1.00", "默认", "AI 服务费 ¥1.00", 2)
	// 不同商户的同名规则互不影响。
	resOther := ResolveProductName(rules, "2000", "TUC9", KindEpay, "ch_b", "E1", "1.00", "默认")
	if resOther.Name != "不该跨商户" || resOther.Rule == nil || resOther.Rule.ID != 7 {
		t.Fatalf("other merchant rule resolution mismatch: %+v", resOther)
	}
	resNoMerchant := ResolveProductName(rules, "", "TUC9", KindEpay, "ch_b", "E1", "1.00", "默认")
	if resNoMerchant.Name != "TUC9" || resNoMerchant.Rule != nil {
		t.Fatalf("empty merchant should not match any rule: %+v", resNoMerchant)
	}
}

func TestResolveProductNameCaptures(t *testing.T) {
	rules := []NameRule{
		{ID: 1, MerchantPID: "1000", Source: "TUC", MatchType: "contains", Target: "AI服务-{rest}", Scope: "all", Priority: 10, Enabled: true},
		{ID: 2, MerchantPID: "1000", Source: `^PKG-(\d+)-(.+)$`, MatchType: "regex", Target: "套餐{2}-{1}", Scope: "all", Priority: 5, Enabled: true},
	}
	cases := []struct{ orig, want string }{
		{"TUC1", "AI服务-1"},
		{"TUC27", "AI服务-27"},
		{"tuc9", "AI服务-9"},
		{"PKG-12-pro", "套餐pro-12"},
	}
	for _, tc := range cases {
		res := ResolveProductName(rules, "1000", tc.orig, KindEpay, "ch", "E1", "1.00", "默认")
		if res.Name != tc.want {
			t.Fatalf("Resolve(%q) = %q, want %q", tc.orig, res.Name, tc.want)
		}
	}
}

func TestResolveProductNameTruncation(t *testing.T) {
	long := ""
	for i := 0; i < 120; i++ {
		long += "测"
	}
	rules := []NameRule{{ID: 1, MerchantPID: "1000", Source: "*", MatchType: "contains", Target: "{name}", Scope: "all", Priority: 1, Enabled: true}}
	res := ResolveProductName(rules, "1000", long, KindWechat, "ch", "E1", "1.00", "默认")
	if len([]rune(res.Name)) != 80 {
		t.Fatalf("resolved rune length = %d, want 80", len([]rune(res.Name)))
	}
	subj := ChannelSubject(KindWechat, "商"+long)
	if len([]byte(subj)) > 120 {
		t.Fatalf("wechat subject bytes = %d, want <=120", len([]byte(subj)))
	}
	ali := ChannelSubject(KindAlipay, long)
	if len([]rune(ali)) != 120 {
		t.Fatalf("alipay subject runes = %d", len([]rune(ali)))
	}
	ep := ChannelSubject(KindEpay, long)
	if len([]rune(ep)) != 60 {
		t.Fatalf("epay subject runes = %d", len([]rune(ep)))
	}
	if ChannelSubject(KindEpay, "   ") != "商品订单" {
		t.Fatal("empty subject fallback")
	}
}

func TestValidRuleScope(t *testing.T) {
	for _, ok := range []string{"all", KindWechat, KindAlipay, KindEpay, "channel:ch_123"} {
		if !ValidRuleScope(ok) {
			t.Fatalf("scope %q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "channel:", "unknown", "channel"} {
		if ValidRuleScope(bad) {
			t.Fatalf("scope %q should be invalid", bad)
		}
	}
}
