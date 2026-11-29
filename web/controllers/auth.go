package controllers

import (
	"encoding/hex"
	"net/http"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	beego "github.com/beego/beego/v2/server/web"
)

const defaultAuthCryptKey = "1234567812345678"

type AuthController struct {
	beego.Controller
}

func (s *AuthController) GetAuthKey() {
	m := make(map[string]interface{})
	defer func() {
		s.Data["json"] = m
		s.ServeJSON()
	}()
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		m["status"] = 0
		return
	}
	authKey := beego.AppConfig.DefaultString("auth_key", "")
	cryptKey := beego.AppConfig.DefaultString("auth_crypt_key", "")
	if authKey == "" || len(cryptKey) != 16 || cryptKey == defaultAuthCryptKey {
		m["status"] = 0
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
	s.ServeJSON()
}
