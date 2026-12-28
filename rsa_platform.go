package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
)

const platformRSAPrivateKeySetting = "platform_rsa_private_key"

func generatePlatformRSAKeyPEM() (string, error) {
	privatePEM, _, err := generateRSAKeyPairPEM()
	return privatePEM, err
}

func generateRSAKeyPairPEM() (string, string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	privatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", err
	}
	publicPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	return privatePEM, publicPEM, nil
}

func platformRSAPublicKeyPEM(privatePEM string) (string, error) {
	key, err := ParseRSAPrivateKey(privatePEM)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func rsaKeyPairMatches(privatePEM, publicPEM string) bool {
	priv, err := ParseRSAPrivateKey(privatePEM)
	if err != nil {
		return false
	}
	pub, err := ParseRSAPublicKey(publicPEM)
	if err != nil {
		return false
	}
	return priv.PublicKey.E == pub.E && priv.PublicKey.N.Cmp(pub.N) == 0
}

// ensurePlatformRSAKey 确保数据库中存在平台 RSA 私钥；首次启动时自动生成。
func (a *App) ensurePlatformRSAKey(ctx context.Context) (bool, error) {
	st, err := a.store.GetSettings(ctx)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(st.PlatformRSAPrivateKey) != "" {
		return false, nil
	}
	keyPEM, err := generatePlatformRSAKeyPEM()
	if err != nil {
		return false, err
	}
	if err := a.store.SetSettingIfEmpty(ctx, platformRSAPrivateKeySetting, keyPEM); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) platformRSAPrivateKey(ctx context.Context) (*rsa.PrivateKey, error) {
	st, err := a.store.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(st.PlatformRSAPrivateKey) == "" {
		return nil, errors.New("平台 RSA 私钥尚未配置")
	}
	return ParseRSAPrivateKey(st.PlatformRSAPrivateKey)
}

func (a *App) platformRSAPublicKeyPEM(ctx context.Context) (string, error) {
	st, err := a.store.GetSettings(ctx)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(st.PlatformRSAPrivateKey) == "" {
		return "", errors.New("平台 RSA 私钥尚未配置")
	}
	return platformRSAPublicKeyPEM(st.PlatformRSAPrivateKey)
}
