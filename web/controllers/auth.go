package controllers

import (
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	beego "github.com/beego/beego/v2/server/web"
)

const (
	defaultAuthCryptKey  = "1234567812345678"
	maxAuthKeyReqPerMin  = 30
	maxTrackedAuthKeyIPs = 10000
)

var authKeyLimiter = common.NewIPRateLimiter(maxAuthKeyReqPerMin, time.Minute, maxTrackedAuthKeyIPs)

func allowAuthKeyRequest(ip string, now time.Time) bool {
	return authKeyLimiter.Allow(ip, now)
}

type AuthController struct {
	beego.Controller
}

func (s *AuthController) Prepare() {
	if !IsRequestHTTPS(s.Ctx.Request) {
		rejectInsecureHTTP(&s.Controller)
		return
	}
}

func (s *AuthController) GetAuthKey() {
	m := make(map[string]interface{})
	defer func() {
		s.Data["json"] = m
		_ = s.ServeJSON()
	}()
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		m["status"] = 0
		return
	}
	if !allowAuthKeyRequest(resolveClientIP(s.Ctx.Request), time.Now()) {
		s.Ctx.Output.SetStatus(http.StatusTooManyRequests)
		m["status"] = 0
		return
	}
	authKey := beego.AppConfig.DefaultString("auth_key", "")
	cryptKey := beego.AppConfig.DefaultString("auth_crypt_key", "")
	reqCryptType := strings.ToLower(strings.TrimSpace(s.GetString("crypt_type")))
	if reqCryptType == "" {
		reqCryptType = strings.ToLower(strings.TrimSpace(beego.AppConfig.DefaultString("auth_crypt_type", "")))
	}
	useGCM := reqCryptType == "aes-gcm" || reqCryptType == "aes gcm"
	validKeyLen := len(cryptKey) == 16
	if useGCM {
		validKeyLen = len(cryptKey) == 16 || len(cryptKey) == 24 || len(cryptKey) == 32
	}
	if authKey == "" || !validKeyLen || cryptKey == defaultAuthCryptKey {
		m["status"] = 0
		return
	}
	if useGCM {
		b, err := crypt.AesGcmEncrypt([]byte(authKey), []byte(cryptKey))
		if err != nil {
			m["status"] = 0
			return
		}
		m["status"] = 1
		m["crypt_auth_key"] = hex.EncodeToString(b)
		m["crypt_type"] = "aes-gcm"
		return
	}
	b, err := crypt.AesEncrypt([]byte(authKey), []byte(cryptKey))
	if err != nil {
		m["status"] = 0
		return
	}
	m["status"] = 1
	m["crypt_auth_key"] = hex.EncodeToString(b)
	m["crypt_type"] = "aes cbc"
}

func (s *AuthController) GetTime() {
	m := make(map[string]interface{})
	m["time"] = time.Now().Unix()
	s.Data["json"] = m
	_ = s.ServeJSON()
}
