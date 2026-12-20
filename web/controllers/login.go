package controllers

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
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

func (self *LoginController) Prepare() {
	if !IsRequestHTTPS(self.Ctx.Request) {
		rejectInsecureHTTP(&self.Controller)
		return
	}
	self.Data["csp_nonce"] = GetCSPNonce(self.Ctx)
}

const (
	maxTrackedLoginIPs         = 10000
	maxRegisterPerIPHour       = 5
	maxRegisteredClients       = 5000
	minPasswordLength          = 6
	defaultRegisterMaxTunnel   = 10
	defaultRegisterMaxConn     = 100
	defaultRegisterFlowLimitMB = 1024
	defaultRegisterRateLimitKB = 1024
)

var (
	loginFailLimiter = common.NewIPRateLimiter(10, time.Minute, maxTrackedLoginIPs)
	registerLimiter  = common.NewIPRateLimiter(maxRegisterPerIPHour, time.Hour, maxTrackedLoginIPs)
)

func isIPTrustedProxy(ipStr string, trustedSpec string) bool {
	if trustedSpec == "" {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	for _, entry := range strings.Split(trustedSpec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
		} else if parsed := net.ParseIP(entry); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}

// resolveClientIP returns the real client IP. Only trusts X-Forwarded-For / X-Real-IP
// when the direct peer RemoteAddr matches an entry in trusted_proxies.
func resolveClientIP(r *http.Request) string {
	directIP := clientRemoteIP(r.RemoteAddr)
	trusted := beego.AppConfig.DefaultString("trusted_proxies", "")
	if trusted == "" || !isIPTrustedProxy(directIP, trusted) {
		return directIP
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(parts[i])
			if net.ParseIP(candidate) == nil {
				continue
			}
			if !isIPTrustedProxy(candidate, trusted) {
				return candidate
			}
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(xri) != nil {
		return xri
	}
	return directIP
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
	ip := resolveClientIP(self.Ctx.Request)

	if loginFailLimiter.IsBlocked(ip, now) {
		return false
	}

	cfgUser := beego.AppConfig.DefaultString("web_username", "")
	cfgPass := beego.AppConfig.DefaultString("web_password", "")

	var auth bool
	var isAdmin bool
	var loginClientID int
	var loginUsername string
	var loginClientEpoch uint64
	if !explicit {
		if cfgUser == "" && cfgPass == "" {
			isAdmin = true
			auth = true
		}
	} else {
		if crypt.ConstantTimeEqual(username, cfgUser) && ((cfgUser == "" && cfgPass == "") || (cfgPass != "" && crypt.CheckPassword(cfgPass, password))) {
			isAdmin = true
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
			v.RLock()
			status := v.Status
			noDisplay := v.NoDisplay
			webUser := v.WebUserName
			webPass := v.WebPassword
			vkey := v.VerifyKey
			cid := v.Id
			v.RUnlock()
			if !status || noDisplay {
				return true
			}
			if webUser == "" && webPass == "" {
				if username == "user" && vkey != "" && crypt.ConstantTimeEqual(vkey, password) {
					auth = true
				}
			} else if webUser != "" && crypt.ConstantTimeEqual(webUser, username) && webPass != "" && crypt.CheckPassword(webPass, password) {
				auth = true
			}
			if auth {
				isAdmin = false
				loginClientID = cid
				loginUsername = webUser
				loginClientEpoch = v.GetSessionEpoch()
				return false
			}
			return true
		})
	}

	if auth {
		self.Ctx.ResponseWriter.Header().Del("Set-Cookie")
		_ = self.SessionRegenerateID()
		_ = self.SetSession("auth", true)
		_ = self.SetSession("isAdmin", isAdmin)
		if isAdmin {
			_ = self.SetSession("adminEpoch", currentAdminSessionEpoch())
			_ = self.DelSession("clientId")
			_ = self.DelSession("username")
			_ = self.DelSession("clientEpoch")
		} else {
			_ = self.DelSession("adminEpoch")
			_ = self.SetSession("clientId", loginClientID)
			_ = self.SetSession("username", loginUsername)
			_ = self.SetSession("clientEpoch", loginClientEpoch)
		}
		_ = self.SetSession("csrf_token", crypt.GetRandomString(32))
		loginFailLimiter.Clear(ip)
		return true
	}

	if explicit {
		loginFailLimiter.RecordFailure(ip, now)
	}
	return false
}

func allowRegisterForIP(ip string, now time.Time) bool {
	return registerLimiter.Allow(ip, now)
}

func getRegisterQuotaInt(key string, defaultVal int) int {
	raw := strings.TrimSpace(beego.AppConfig.DefaultString(key, ""))
	if raw == "" {
		return defaultVal
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return defaultVal
	}
	return v
}

func (self *LoginController) Register() {
	if self.Ctx.Request.Method == http.MethodGet {
		self.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
		self.TplName = "login/register.html"
		return
	}
	if b, err := beego.AppConfig.Bool("allow_user_register"); err != nil || !b {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "register is not allow"}
		_ = self.ServeJSON()
		return
	}
	ip := resolveClientIP(self.Ctx.Request)
	if !allowRegisterForIP(ip, time.Now()) {
		self.Ctx.Output.SetStatus(http.StatusTooManyRequests)
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "too many registration attempts, please try again later"}
		_ = self.ServeJSON()
		return
	}
	if common.GeSynctMapLen(&file.GetDb().JsonDb.Clients) >= maxRegisteredClients {
		self.Ctx.Output.SetStatus(http.StatusForbidden)
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "client capacity limit reached"}
		_ = self.ServeJSON()
		return
	}
	username := self.GetString("username")
	password := self.GetString("password")
	if strings.TrimSpace(username) == "" || len(username) > 64 || username == "user" || username == beego.AppConfig.DefaultString("web_username", "") {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "please check your input"}
		_ = self.ServeJSON()
		return
	}
	if len(password) < minPasswordLength {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "password must be at least 6 characters"}
		_ = self.ServeJSON()
		return
	}
	if len(password) > 72 {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "password length must not exceed 72 bytes"}
		_ = self.ServeJSON()
		return
	}
	hashed, err := crypt.HashPassword(password)
	if err != nil {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "register failed"}
		_ = self.ServeJSON()
		return
	}
	maxTunnel := getRegisterQuotaInt("default_register_max_tunnel", defaultRegisterMaxTunnel)
	maxConn := getRegisterQuotaInt("default_register_max_conn", defaultRegisterMaxConn)
	flowLimit := int64(getRegisterQuotaInt("default_register_flow_limit", defaultRegisterFlowLimitMB))
	rateLimit := file.ClampRateLimit(getRegisterQuotaInt("default_register_rate_limit", defaultRegisterRateLimitKB))
	t := &file.Client{
		Id:           int(file.GetDb().JsonDb.GetClientId()),
		Status:       true,
		Cnf:          &file.Config{},
		WebUserName:  username,
		WebPassword:  hashed,
		MaxTunnelNum: maxTunnel,
		MaxConn:      maxConn,
		RateLimit:    rateLimit,
		Flow:         &file.Flow{FlowLimit: flowLimit},
	}
	if err := file.GetDb().NewClient(t); err != nil {
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
	} else {
		self.Data["json"] = map[string]interface{}{"status": 1, "msg": "register success"}
	}
	_ = self.ServeJSON()
}

func (self *LoginController) Out() {
	if self.Ctx.Request.Method == http.MethodPost {
		sessionToken, _ := self.GetSession("csrf_token").(string)
		reqToken := self.Ctx.Input.Header("X-CSRF-Token")
		if reqToken == "" {
			reqToken = self.GetString("_csrf")
		}
		if sessionToken != "" && !crypt.ConstantTimeEqual(sessionToken, reqToken) {
			self.Ctx.Output.SetStatus(http.StatusForbidden)
			_ = self.Ctx.Output.Body([]byte("invalid csrf token"))
			self.StopRun()
			return
		}
	} else {
		// Block cross-site GET logout CSRF via Fetch Metadata or cross-origin Referer/Origin.
		if fetchSite := strings.ToLower(self.Ctx.Input.Header("Sec-Fetch-Site")); fetchSite == "cross-site" {
			self.Ctx.Output.SetStatus(http.StatusForbidden)
			_ = self.Ctx.Output.Body([]byte("forbidden"))
			self.StopRun()
			return
		}
		reqHost := strings.ToLower(self.Ctx.Request.Host)
		for _, hdr := range []string{"Origin", "Referer"} {
			if raw := self.Ctx.Input.Header(hdr); raw != "" {
				if u, err := url.Parse(raw); err == nil && u.Host != "" && !strings.EqualFold(u.Host, reqHost) {
					self.Ctx.Output.SetStatus(http.StatusForbidden)
					_ = self.Ctx.Output.Body([]byte("forbidden"))
					self.StopRun()
					return
				}
			}
		}
	}
	safeDestroySession(&self.Controller)
	self.Redirect(beego.AppConfig.DefaultString("web_base_url", "")+"/login/index", http.StatusFound)
}
