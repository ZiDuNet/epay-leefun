package main

import (
	"net/http"
	"strings"
)

const (
	ScenePC     = "pc"
	SceneMobile = "mobile"
	SceneWeChat = "wechat"
	SceneAlipay = "alipay"
)

func SceneLabel(scene string) string {
	switch NormalizeScene(scene) {
	case ScenePC:
		return "电脑端"
	case SceneMobile:
		return "手机浏览器"
	case SceneWeChat:
		return "微信内浏览器"
	case SceneAlipay:
		return "支付宝内浏览器"
	default:
		return "未识别"
	}
}

// NormalizeScene 把外部传入的 device 值归一为内部支付场景。
func NormalizeScene(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pc", "web", "desktop", "computer":
		return ScenePC
	case "mobile", "h5", "wap", "phone", "android", "ios":
		return SceneMobile
	case "wechat", "weixin", "wx", "micromessenger":
		return SceneWeChat
	case "alipay", "alipayclient":
		return SceneAlipay
	default:
		return ""
	}
}

// DetectSceneFromRequest 根据浏览器 User-Agent 判断付款人所在场景。
func DetectSceneFromRequest(r *http.Request) string {
	if r == nil {
		return ScenePC
	}
	ua := strings.ToLower(r.UserAgent())
	switch {
	case strings.Contains(ua, "micromessenger"):
		return SceneWeChat
	case strings.Contains(ua, "alipayclient"):
		return SceneAlipay
	case strings.Contains(ua, "mobile"), strings.Contains(ua, "android"),
		strings.Contains(ua, "iphone"), strings.Contains(ua, "ipad"),
		strings.Contains(ua, "ipod"), strings.Contains(ua, "windows phone"),
		strings.Contains(ua, "harmonyos"), strings.Contains(ua, "openharmony"):
		return SceneMobile
	default:
		return ScenePC
	}
}

// SceneForMapi 用于 mapi.php 即时下单：优先使用请求方传入的 device，再参考当前请求 UA，否则按 PC。
func SceneForMapi(deviceParam string, r *http.Request) string {
	if s := NormalizeScene(deviceParam); s != "" {
		return s
	}
	if r != nil {
		if s := DetectSceneFromRequest(r); s != ScenePC {
			return s
		}
	}
	return ScenePC
}

// upstreamDevice 把内部场景转换为标准易支付上游约定：pc / mobile。
func upstreamDevice(scene string) string {
	if NormalizeScene(scene) == ScenePC {
		return "pc"
	}
	return "mobile"
}

func modeAutoRedirects(mode string) bool {
	switch mode {
	case ModeRedirect, ModePage, ModeH5, ModeWap:
		return true
	default:
		return false
	}
}
