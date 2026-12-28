package main

import (
	"crypto"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

func RandomHex(nBytes int) string {
	if nBytes <= 0 {
		nBytes = 16
	}
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败极罕见；仍然返回可用的随机性更好的兜底会让调用方误以为安全，这里直接 panic 前转为空由调用方处理
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func MD5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// SignContent 生成易支付待签名串：剔除指定字段与空值，按参数名 ASCII 升序，k=v 以 & 连接。
func SignContent(params map[string]string, exclude ...string) string {
	skip := make(map[string]bool, len(exclude)+2)
	for _, k := range exclude {
		skip[k] = true
	}
	keys := make([]string, 0, len(params))
	for k, v := range params {
		if skip[k] || strings.TrimSpace(v) == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+params[k])
	}
	return strings.Join(parts, "&")
}

// EpaySign 彩虹易支付 MD5 签名：待签名串末尾直接拼接商户密钥。
func EpaySign(params map[string]string, key string) string {
	return MD5Hex(SignContent(params, "sign", "sign_type") + key)
}

func EpayVerify(params map[string]string, key string) bool {
	if key == "" {
		return false
	}
	provided := strings.ToLower(strings.TrimSpace(params["sign"]))
	if provided == "" {
		return false
	}
	expected := EpaySign(params, key)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

const epayRSATimestampTolerance int64 = 300

// EpayRSASignContent 生成与 go-epay 兼容的 RSA 待签名串。
// 规则：剔除 sign、sign_type、空白值，按参数名升序，以 k=v 用 & 连接；不进行 URL 编码。
// 为了防止参数边界歧义，参数名不能为空或包含 &、=，参数值不能包含 &（响应验签场景允许值中含 &）。
func EpayRSASignContent(params map[string]string, allowAmpersandValues bool) (string, error) {
	keys := make([]string, 0, len(params))
	for k, v := range params {
		if k == "sign" || k == "sign_type" {
			continue
		}
		if strings.Trim(v, " \t\n\r\x00\x0b") == "" {
			continue
		}
		if k == "" || strings.ContainsAny(k, "&=") {
			return "", fmt.Errorf("参数名无效: %q", k)
		}
		if !allowAmpersandValues && strings.Contains(v, "&") {
			return "", fmt.Errorf("参数 %q 的值不能包含 &", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+params[k])
	}
	return strings.Join(parts, "&"), nil
}

func EpayRSASignParams(params map[string]string, key *rsa.PrivateKey, allowAmpersandValues bool) error {
	if key == nil {
		return errors.New("RSA 私钥为空")
	}
	content, err := EpayRSASignContent(params, allowAmpersandValues)
	if err != nil {
		return err
	}
	sig, err := RSASignSHA256Base64(key, content)
	if err != nil {
		return err
	}
	params["sign"] = sig
	return nil
}

func EpayRSAVerifyParams(params map[string]string, pub *rsa.PublicKey, allowAmpersandValues bool) (bool, error) {
	if pub == nil {
		return false, errors.New("RSA 公钥为空")
	}
	if strings.TrimSpace(params["sign"]) == "" {
		return false, nil
	}
	content, err := EpayRSASignContent(params, allowAmpersandValues)
	if err != nil {
		return false, err
	}
	if err := RSAVerifySHA256Base64(pub, content, params["sign"]); err != nil {
		return false, nil
	}
	return true, nil
}

func validEpayRSATimestamp(raw string) bool {
	ts, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return false
	}
	skew := time.Now().Unix() - ts
	return skew <= epayRSATimestampTolerance && skew >= -epayRSATimestampTolerance
}

// VerifyMerchantRequest 验证商户请求签名（按商户配置选择 MD5 或 RSA）。
func VerifyMerchantRequest(params map[string]string, m *Merchant) error {
	if m == nil {
		return errors.New("商户不存在")
	}
	if m.IsRSA() {
		if !strings.EqualFold(strings.TrimSpace(params["sign_type"]), "RSA") {
			return errors.New("RSA 商户请求必须使用 sign_type=RSA")
		}
		if !validEpayRSATimestamp(params["timestamp"]) {
			return errors.New("RSA 请求 timestamp 缺失或已过期")
		}
		pub, err := ParseRSAPublicKey(m.RSAPublicKey)
		if err != nil {
			return errors.New("商户 RSA 公钥无效")
		}
		ok, err := EpayRSAVerifyParams(params, pub, false)
		if err != nil || !ok {
			return errors.New("签名校验失败")
		}
		return nil
	}
	if st := strings.TrimSpace(params["sign_type"]); st != "" && !strings.EqualFold(st, "MD5") {
		return errors.New("该商户仅支持 MD5 签名")
	}
	if !EpayVerify(params, m.Secret) {
		return errors.New("签名校验失败")
	}
	return nil
}

func SecureEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func decodeRawBase64(raw string) ([]byte, error) {
	clean := strings.NewReplacer("\n", "", "\r", "", " ", "", "\t", "").Replace(strings.TrimSpace(raw))
	if clean == "" {
		return nil, errors.New("密钥内容为空")
	}
	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("Base64 解码失败: %w", err)
	}
	return der, nil
}

// ParseRSAPrivateKey 支持 PKCS#8 / PKCS#1 的 PEM，或支付宝工具导出的纯 Base64。
func ParseRSAPrivateKey(raw string) (*rsa.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("私钥为空")
	}
	var derBlocks [][]byte
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		derBlocks = append(derBlocks, block.Bytes)
	} else {
		der, err := decodeRawBase64(raw)
		if err != nil {
			return nil, fmt.Errorf("私钥解析失败: %w", err)
		}
		derBlocks = append(derBlocks, der)
	}
	for _, der := range derBlocks {
		if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
			rk, ok := k.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("私钥不是 RSA 类型")
			}
			return rk, nil
		}
		if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
			return k, nil
		}
	}
	return nil, errors.New("无法识别 RSA 私钥格式（支持 PKCS#8 / PKCS#1）")
}

// ParseRSAPublicKey 支持公钥 PEM、证书 PEM、PKCS#1/PKIX 以及纯 Base64。
func ParseRSAPublicKey(raw string) (*rsa.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("公钥为空")
	}
	var der []byte
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		if strings.Contains(block.Type, "CERTIFICATE") {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("证书解析失败: %w", err)
			}
			rk, ok := cert.PublicKey.(*rsa.PublicKey)
			if !ok {
				return nil, errors.New("证书中的公钥不是 RSA 类型")
			}
			return rk, nil
		}
		der = block.Bytes
	} else {
		var err error
		der, err = decodeRawBase64(raw)
		if err != nil {
			return nil, fmt.Errorf("公钥解析失败: %w", err)
		}
	}
	if pk, err := x509.ParsePKIXPublicKey(der); err == nil {
		rk, ok := pk.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("公钥不是 RSA 类型")
		}
		return rk, nil
	}
	if rk, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return rk, nil
	}
	if cert, err := x509.ParseCertificate(der); err == nil {
		rk, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("证书中的公钥不是 RSA 类型")
		}
		return rk, nil
	}
	return nil, errors.New("无法识别 RSA 公钥格式")
}

func RSASignSHA256Base64(key *rsa.PrivateKey, content string) (string, error) {
	if key == nil {
		return "", errors.New("RSA 私钥为空")
	}
	sum := sha256.Sum256([]byte(content))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

func RSAVerifySHA256Base64(key *rsa.PublicKey, content, signatureB64 string) error {
	if key == nil {
		return errors.New("RSA 公钥为空")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil {
		return fmt.Errorf("签名 Base64 解码失败: %w", err)
	}
	sum := sha256.Sum256([]byte(content))
	return rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig)
}

// AlipayRequestSignContent 支付宝请求签名：剔除 sign，保留 sign_type 与其余非空参数。
func AlipayRequestSignContent(params map[string]string) string {
	return SignContent(params, "sign")
}

// AlipayNotifySignContent 支付宝通知验签：剔除 sign 与 sign_type。
func AlipayNotifySignContent(params map[string]string) string {
	return SignContent(params, "sign", "sign_type")
}

// ---------- 管理员密码（PBKDF2-HMAC-SHA256） ----------

const pbkdf2Iterations = 210000

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := func(data []byte) []byte {
		mac := hmac.New(sha256.New, password)
		mac.Write(data)
		return mac.Sum(nil)
	}
	hashLen := sha256.Size
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	for block := 1; block <= blocks; block++ {
		msg := make([]byte, len(salt)+4)
		copy(msg, salt)
		msg[len(salt)] = byte(block >> 24)
		msg[len(salt)+1] = byte(block >> 16)
		msg[len(salt)+2] = byte(block >> 8)
		msg[len(salt)+3] = byte(block)
		u := prf(msg)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 2; i <= iter; i++ {
			u = prf(u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("密码不能为空")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(key)), nil
}

func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	var iter int
	if _, err := fmt.Sscanf(parts[1], "%d", &iter); err != nil || iter <= 0 || iter > 5000000 {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(parts[2])
	want, err2 := base64.StdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}
