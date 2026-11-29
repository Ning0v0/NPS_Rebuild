package controllers

import (
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server"
	beego "github.com/beego/beego/v2/server/web"
)

type LoginController struct {
	beego.Controller
}

var (
	ipRecordMu sync.Mutex
	ipRecord   = make(map[string]*record)
)

type record struct {
	hasLoginFailTimes int
	lastLoginTime     time.Time
}

func clientRemoteIP(remoteAddr string) string {
	ip, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return ip
}

func (self *LoginController) Index() {
	// Try login implicitly only if explicitly configured with empty web_username and web_password.
	webBaseUrl := beego.AppConfig.DefaultString("web_base_url", "")
	if self.doLogin("", "", false) {
		self.Redirect(webBaseUrl+"/index/index", http.StatusFound)
		self.StopRun()
		return
	}
	self.Data["web_base_url"] = webBaseUrl
	self.Data["register_allow"], _ = beego.AppConfig.Bool("allow_user_register")
	self.TplName = "login/index.html"
}

func (self *LoginController) Verify() {
	if self.Ctx.Request.Method != http.MethodPost {
		self.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "method not allowed"}
		self.ServeJSON()
		return
	}
	username := self.GetString("username")
	password := self.GetString("password")
	if self.doLogin(username, password, true) {
		self.Data["json"] = map[string]interface{}{"status": 1, "msg": "login success"}
	} else {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "username or password incorrect"}
	}
	self.ServeJSON()
}

func (self *LoginController) doLogin(username, password string, explicit bool) bool {
	now := time.Now()
	ip := clientRemoteIP(self.Ctx.Request.RemoteAddr)

	ipRecordMu.Lock()
	clearExpiredIPRecordsLocked(now)
	if vv, ok := ipRecord[ip]; ok {
		if now.Sub(vv.lastLoginTime) >= time.Minute {
			vv.hasLoginFailTimes = 0
		}
		if vv.hasLoginFailTimes >= 10 {
			ipRecordMu.Unlock()
			return false
		}
	}
	ipRecordMu.Unlock()

	cfgUser := beego.AppConfig.DefaultString("web_username", "")
	cfgPass := beego.AppConfig.DefaultString("web_password", "")

	var auth bool
	if !explicit {
		if cfgUser == "" && cfgPass == "" {
			self.SetSession("isAdmin", true)
			self.DelSession("clientId")
			self.DelSession("username")
			auth = true
		}
	} else {
		if crypt.ConstantTimeEqual(username, cfgUser) && ((cfgUser == "" && cfgPass == "") || (cfgPass != "" && crypt.CheckPassword(cfgPass, password))) {
			self.SetSession("isAdmin", true)
			self.DelSession("clientId")
			self.DelSession("username")
			auth = true
			if server.Bridge != nil {
				server.Bridge.Register.Store(common.GetIpByAddr(ip), now.Add(2*time.Hour))
			}
		}
	}

	b, err := beego.AppConfig.Bool("allow_user_login")
	if explicit && err == nil && b && !auth {
		file.GetDb().JsonDb.Clients.Range(func(key, value interface{}) bool {
			v := value.(*file.Client)
			if !v.Status || v.NoDisplay {
				return true
			}
			if v.WebUserName == "" && v.WebPassword == "" {
				if username == "user" && v.VerifyKey != "" && crypt.ConstantTimeEqual(v.VerifyKey, password) {
					auth = true
				}
			} else if v.WebUserName != "" && crypt.ConstantTimeEqual(v.WebUserName, username) && v.WebPassword != "" && crypt.CheckPassword(v.WebPassword, password) {
				auth = true
			}
			if auth {
				self.SetSession("isAdmin", false)
				self.SetSession("clientId", v.Id)
				self.SetSession("username", v.WebUserName)
				return false
			}
			return true
		})
	}

	if auth {
		self.SetSession("auth", true)
		self.SetSession("csrf_token", crypt.GetRandomString(32))
		ipRecordMu.Lock()
		delete(ipRecord, ip)
		ipRecordMu.Unlock()
		return true
	}

	if explicit {
		ipRecordMu.Lock()
		if vv, ok := ipRecord[ip]; ok {
			vv.lastLoginTime = now
			vv.hasLoginFailTimes++
		} else {
			ipRecord[ip] = &record{
				hasLoginFailTimes: 1,
				lastLoginTime:     now,
			}
		}
		ipRecordMu.Unlock()
	}
	return false
}

func (self *LoginController) Register() {
	if self.Ctx.Request.Method == http.MethodGet {
		self.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
		self.TplName = "login/register.html"
		return
	}
	if b, err := beego.AppConfig.Bool("allow_user_register"); err != nil || !b {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "register is not allow"}
		self.ServeJSON()
		return
	}
	username := self.GetString("username")
	password := self.GetString("password")
	if username == "" || password == "" || username == "user" || username == beego.AppConfig.DefaultString("web_username", "") {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "please check your input"}
		self.ServeJSON()
		return
	}
	hashed, err := crypt.HashPassword(password)
	if err != nil {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "register failed"}
		self.ServeJSON()
		return
	}
	t := &file.Client{
		Id:          int(file.GetDb().JsonDb.GetClientId()),
		Status:      true,
		Cnf:         &file.Config{},
		WebUserName: username,
		WebPassword: hashed,
		Flow:        &file.Flow{},
	}
	if err := file.GetDb().NewClient(t); err != nil {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
	} else {
		self.Data["json"] = map[string]interface{}{"status": 1, "msg": "register success"}
	}
	self.ServeJSON()
}

func (self *LoginController) Out() {
	self.DestroySession()
	self.Redirect(beego.AppConfig.DefaultString("web_base_url", "")+"/login/index", http.StatusFound)
}

func clearExpiredIPRecordsLocked(now time.Time) {
	if len(ipRecord) == 0 {
		return
	}
	for k, v := range ipRecord {
		if now.Sub(v.lastLoginTime) >= time.Minute {
			delete(ipRecord, k)
		}
	}
}
