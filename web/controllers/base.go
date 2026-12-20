package controllers

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/Ning0v0/NPS_Rebuild/server"
	beego "github.com/beego/beego/v2/server/web"
)

const (
	hmacReplayTTL       = 60 * time.Second
	maxHmacReplayNonces = 10000
	maxAPIAuthFailsMin  = 20
)

type nonceEntry struct {
	nonce string
	exp   time.Time
	elem  *list.Element
}

var (
	hmacReplayMu      sync.Mutex
	hmacReplayNonces  = make(map[string]*nonceEntry)
	hmacReplayOrder   = list.New()
	adminSessionEpoch atomic.Uint64
	apiAuthLimiter    = common.NewIPRateLimiter(maxAPIAuthFailsMin, time.Minute, 10000)
)

func init() {
	adminSessionEpoch.Store(1)
}

func currentAdminSessionEpoch() uint64 {
	return adminSessionEpoch.Load()
}

func bumpAdminSessionEpoch() {
	adminSessionEpoch.Add(1)
}

func consumeHMACNonce(nonce string, now time.Time) bool {
	hmacReplayMu.Lock()
	defer hmacReplayMu.Unlock()
	for hmacReplayOrder.Len() > 0 {
		front := hmacReplayOrder.Front()
		rec := front.Value.(*nonceEntry)
		if !now.After(rec.exp) {
			break
		}
		hmacReplayOrder.Remove(front)
		delete(hmacReplayNonces, rec.nonce)
	}
	if _, seen := hmacReplayNonces[nonce]; seen {
		return false
	}
	for len(hmacReplayNonces) >= maxHmacReplayNonces && hmacReplayOrder.Len() > 0 {
		front := hmacReplayOrder.Front()
		rec := front.Value.(*nonceEntry)
		hmacReplayOrder.Remove(front)
		delete(hmacReplayNonces, rec.nonce)
	}
	rec := &nonceEntry{nonce: nonce, exp: now.Add(hmacReplayTTL)}
	rec.elem = hmacReplayOrder.PushBack(rec)
	hmacReplayNonces[nonce] = rec
	return true
}

type BaseController struct {
	beego.Controller
	controllerName  string
	actionName      string
	apiAuthed       bool
	isAdminUser     bool
	currentClientID int
	hasClientID     bool
}

func isLegacyMD5APIAllowed() bool {
	b, err := beego.AppConfig.Bool("allow_legacy_md5_api")
	return err == nil && b
}

func isHMACNonceRequired() bool {
	raw := strings.TrimSpace(beego.AppConfig.DefaultString("hmac_require_nonce", ""))
	if raw == "" {
		return true
	}
	return !strings.EqualFold(raw, "false") && raw != "0"
}

func isHMACBodyHashRequired() bool {
	raw := strings.TrimSpace(beego.AppConfig.DefaultString("hmac_require_body_sha256", ""))
	if raw == "" {
		return true
	}
	return !strings.EqualFold(raw, "false") && raw != "0"
}

func isValidAPIAuth(md5Key string, timestamp int, configKey string, now int64) bool {
	if !isLegacyMD5APIAllowed() || configKey == "" || md5Key == "" {
		return false
	}
	diff := now - int64(timestamp)
	if diff < -20 || diff > 20 {
		return false
	}
	expected := crypt.Md5(configKey + strconv.Itoa(timestamp))
	return crypt.ConstantTimeEqual(strings.ToLower(md5Key), expected)
}

// isValidHMACAPIAuth verifies modern header-based HMAC-SHA256 request signatures:
//   - Signed string: timestamp + "\n" + [nonce + "\n"] + METHOD + "\n" + path[?rawQuery] + ["\n" + body_sha256]
//   - X-NPS-Nonce is mandatory unless hmac_require_nonce=false.
//   - X-NPS-Body-SHA256 is mandatory for non-empty request bodies unless hmac_require_body_sha256=false.
func isValidHMACAPIAuth(sig, tsHeader, nonce, bodyHashHeader string, rawBody []byte, method, reqPath, rawQuery, configKey string, now int64) bool {
	if configKey == "" || sig == "" || tsHeader == "" {
		return false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(tsHeader), 10, 64)
	if err != nil {
		return false
	}
	diff := now - ts
	if diff < -20 || diff > 20 {
		return false
	}
	nonce = strings.TrimSpace(nonce)
	if isHMACNonceRequired() && nonce == "" {
		return false
	}
	if len(nonce) > 128 {
		return false
	}
	bodyHashHeader = strings.ToLower(strings.TrimSpace(bodyHashHeader))
	if len(rawBody) > 0 && isHMACBodyHashRequired() && bodyHashHeader == "" {
		return false
	}
	if bodyHashHeader != "" {
		sum := sha256.Sum256(rawBody)
		if !crypt.ConstantTimeEqual(hex.EncodeToString(sum[:]), bodyHashHeader) {
			return false
		}
	}
	reqTarget := reqPath
	if rawQuery != "" {
		reqTarget = reqPath + "?" + rawQuery
	}
	var sb strings.Builder
	sb.WriteString(strconv.FormatInt(ts, 10))
	sb.WriteByte('\n')
	if nonce != "" {
		sb.WriteString(nonce)
		sb.WriteByte('\n')
	}
	sb.WriteString(strings.ToUpper(method))
	sb.WriteByte('\n')
	sb.WriteString(reqTarget)
	if bodyHashHeader != "" {
		sb.WriteByte('\n')
		sb.WriteString(bodyHashHeader)
	}
	expected := crypt.HmacSha256(configKey, sb.String())
	if !crypt.ConstantTimeEqual(strings.ToLower(strings.TrimSpace(sig)), expected) {
		return false
	}
	if nonce != "" {
		return consumeHMACNonce(nonce, time.Unix(now, 0))
	}
	return true
}

func (s *BaseController) isAdmin() bool {
	return s.isAdminUser
}

func (s *BaseController) currentClientIDVal() (int, bool) {
	return s.currentClientID, s.hasClientID
}

func safeDestroySession(c *beego.Controller) {
	if c == nil || c.Ctx == nil || c.Ctx.Input == nil || c.Ctx.Input.CruSession == nil || beego.GlobalSessions == nil {
		return
	}
	_ = c.DestroySession()
}

func (s *BaseController) abortUnauthorized() {
	if s.IsAjax() || s.Ctx.Request.Method != http.MethodGet {
		s.Ctx.Output.SetStatus(http.StatusUnauthorized)
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "unauthorized"}
		_ = s.ServeJSON()
	} else {
		s.Redirect(beego.AppConfig.DefaultString("web_base_url", "")+"/login/index", http.StatusFound)
	}
	s.StopRun()
}

func (s *BaseController) abortForbidden(msg string) {
	if msg == "" {
		msg = "forbidden"
	}
	s.Ctx.Output.SetStatus(http.StatusForbidden)
	if s.IsAjax() || s.Ctx.Request.Method != http.MethodGet {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": msg}
		_ = s.ServeJSON()
	} else {
		s.error()
		_ = s.Render()
	}
	s.StopRun()
}

// IsRequestHTTPS returns true when the request arrived over direct TLS or from a
// configured trusted_proxies peer asserting X-Forwarded-Proto: https.
func IsRequestHTTPS(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	trusted := strings.TrimSpace(beego.AppConfig.DefaultString("trusted_proxies", ""))
	if trusted == "" {
		return false
	}
	directIP := clientRemoteIP(r.RemoteAddr)
	if !isIPTrustedProxy(directIP, trusted) {
		return false
	}
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if idx := strings.IndexByte(proto, ','); idx >= 0 {
		proto = strings.TrimSpace(proto[:idx])
	}
	return strings.EqualFold(proto, "https")
}

// IsSafeRedirectHost reports whether host is safe to construct an HTTPS redirect target.
func IsSafeRedirectHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '@' || c == '?' || c == '#' {
			return false
		}
	}
	return true
}

// IsAllowedRedirectHost validates that Host is syntactically safe and, when an explicit
// web_allowed_hosts or customized web_host is configured, matches an authorized host.
func IsAllowedRedirectHost(host string) bool {
	if !IsSafeRedirectHost(host) {
		return false
	}
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	hostname = strings.Trim(strings.TrimSpace(hostname), "[]")
	if hostname == "" {
		return false
	}
	if strings.EqualFold(hostname, "localhost") {
		return true
	}
	if ip := net.ParseIP(hostname); ip != nil && ip.IsLoopback() {
		return true
	}

	allowedRaw := strings.TrimSpace(beego.AppConfig.DefaultString("web_allowed_hosts", ""))
	if allowedRaw != "" {
		for _, entry := range strings.Split(allowedRaw, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			if h, _, err := net.SplitHostPort(entry); err == nil {
				entry = h
			}
			entry = strings.Trim(entry, "[]")
			if strings.EqualFold(hostname, entry) {
				return true
			}
		}
		return false
	}

	webHost := strings.TrimSpace(beego.AppConfig.DefaultString("web_host", ""))
	if webHost != "" && !strings.EqualFold(webHost, "a.o.com") {
		if h, _, err := net.SplitHostPort(webHost); err == nil {
			webHost = h
		}
		webHost = strings.Trim(webHost, "[]")
		if strings.EqualFold(hostname, webHost) {
			return true
		}
		// Permit direct IP access (e.g. https://<server-ip>:8080)
		if net.ParseIP(hostname) != nil {
			return true
		}
		return false
	}
	// When web_host is left at sample "a.o.com" or empty, only permit literal IPs (and localhost/loopback above)
	// so unconfigured domains cannot be used for Host-header open redirects.
	return net.ParseIP(hostname) != nil
}

// IsLoopbackHealthProbe reports whether r is a plain local healthcheck to /healthz.
func IsLoopbackHealthProbe(r *http.Request) bool {
	if r == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	base := strings.TrimSuffix(beego.AppConfig.DefaultString("web_base_url", ""), "/")
	if r.URL.Path != "/healthz" && (base == "" || r.URL.Path != base+"/healthz") {
		return false
	}
	ip := net.ParseIP(strings.Trim(clientRemoteIP(r.RemoteAddr), "[]"))
	return ip != nil && ip.IsLoopback()
}

func rejectInsecureHTTP(c *beego.Controller) {
	c.Ctx.Output.SetStatus(http.StatusUpgradeRequired)
	c.Ctx.Output.Header("Cache-Control", "no-store")
	if c.IsAjax() || c.Ctx.Request.Method != http.MethodGet {
		c.Data["json"] = map[string]interface{}{"status": 0, "msg": "HTTPS is required"}
		_ = c.ServeJSON()
	} else {
		_ = c.Ctx.Output.Body([]byte("HTTPS is required"))
	}
	c.StopRun()
}

// Prepare validates HTTPS transport, authentication, CSRF tokens, and multi-user authorization.
func (s *BaseController) Prepare() {
	if !IsRequestHTTPS(s.Ctx.Request) {
		rejectInsecureHTTP(&s.Controller)
		return
	}
	s.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
	s.Data["version"] = version.VERSION
	s.Data["csp_nonce"] = GetCSPNonce(s.Ctx)
	controllerName, actionName := s.GetControllerAndAction()
	if strings.HasSuffix(controllerName, "Controller") {
		s.controllerName = strings.ToLower(controllerName[0 : len(controllerName)-len("Controller")])
	} else {
		s.controllerName = strings.ToLower(controllerName)
	}
	s.actionName = strings.ToLower(actionName)

	// Web API verification:
	// Preferred: HMAC-SHA256 headers (X-NPS-Signature + X-NPS-Timestamp)
	// Legacy compatible: auth_key=md5(config_auth_key+timestamp) & timestamp (within +-20s)
	nowTime := time.Now()
	nowUnix := nowTime.Unix()
	md5Key := s.GetString("auth_key")
	timestamp := s.getIntNoErr("timestamp")
	configKey := beego.AppConfig.DefaultString("auth_key", "")
	hmacSig := s.Ctx.Input.Header("X-NPS-Signature")
	hmacTs := s.Ctx.Input.Header("X-NPS-Timestamp")
	hmacNonce := s.Ctx.Input.Header("X-NPS-Nonce")
	hmacBodyHash := s.Ctx.Input.Header("X-NPS-Body-SHA256")
	hasAPICreds := md5Key != "" || hmacSig != "" || hmacTs != ""
	clientIP := resolveClientIP(s.Ctx.Request)
	if hasAPICreds && apiAuthLimiter.IsBlocked(clientIP, nowTime) {
		s.Ctx.Output.SetStatus(http.StatusTooManyRequests)
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "too many invalid API auth attempts"}
		_ = s.ServeJSON()
		s.StopRun()
		return
	}
	if isValidHMACAPIAuth(hmacSig, hmacTs, hmacNonce, hmacBodyHash, s.Ctx.Input.RequestBody, s.Ctx.Request.Method, s.Ctx.Request.URL.Path, s.Ctx.Request.URL.RawQuery, configKey, nowUnix) ||
		isValidAPIAuth(md5Key, timestamp, configKey, nowUnix) {
		apiAuthLimiter.Clear(clientIP)
		s.apiAuthed = true
		s.isAdminUser = true
		s.Data["isAdmin"] = true
	} else {
		if hasAPICreds {
			apiAuthLimiter.RecordFailure(clientIP, nowTime)
		}
		if s.GetSession("auth") != true {
			s.abortUnauthorized()
			return
		}
		isAdmin, ok := s.GetSession("isAdmin").(bool)
		if !ok {
			safeDestroySession(&s.Controller)
			s.abortUnauthorized()
			return
		}
		if isAdmin {
			epoch, ok := s.GetSession("adminEpoch").(uint64)
			if !ok || epoch != currentAdminSessionEpoch() {
				safeDestroySession(&s.Controller)
				s.abortUnauthorized()
				return
			}
		}
		s.isAdminUser = isAdmin

		csrf, ok := s.GetSession("csrf_token").(string)
		if !ok || csrf == "" {
			csrf = crypt.GetRandomString(32)
			_ = s.SetSession("csrf_token", csrf)
		}
		s.Data["csrf_token"] = csrf

		method := s.Ctx.Request.Method
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions && method != http.MethodTrace {
			reqToken := s.Ctx.Input.Header("X-CSRF-Token")
			if reqToken == "" {
				reqToken = s.GetString("_csrf")
			}
			if !crypt.ConstantTimeEqual(reqToken, csrf) {
				s.abortForbidden("invalid csrf token")
				return
			}
		}

		if !isAdmin {
			clientID, ok := s.GetSession("clientId").(int)
			if !ok || clientID <= 0 {
				safeDestroySession(&s.Controller)
				s.abortUnauthorized()
				return
			}
			cli, cliErr := file.GetDb().GetClient(clientID)
			sessEpoch, epochOK := s.GetSession("clientEpoch").(uint64)
			if cliErr != nil || cli == nil || !cli.IsActive() || !epochOK || sessEpoch != cli.GetSessionEpoch() {
				safeDestroySession(&s.Controller)
				s.abortUnauthorized()
				return
			}
			s.currentClientID = clientID
			s.hasClientID = true
			s.Data["isAdmin"] = false
			s.Data["username"] = s.GetSession("username")
			s.checkUserAuth()
			s.Ctx.Input.SetData("client_id", clientID)
			s.Ctx.Input.SetParam("client_id", strconv.Itoa(clientID))
		} else {
			s.Data["isAdmin"] = true
		}
	}

	s.Data["https_just_proxy"], _ = beego.AppConfig.Bool("https_just_proxy")
	s.Data["allow_user_login"], _ = beego.AppConfig.Bool("allow_user_login")
	s.Data["allow_flow_limit"], _ = beego.AppConfig.Bool("allow_flow_limit")
	s.Data["allow_rate_limit"], _ = beego.AppConfig.Bool("allow_rate_limit")
	s.Data["allow_connection_num_limit"], _ = beego.AppConfig.Bool("allow_connection_num_limit")
	s.Data["allow_multi_ip"], _ = beego.AppConfig.Bool("allow_multi_ip")
	s.Data["system_info_display"], _ = beego.AppConfig.Bool("system_info_display")
	s.Data["allow_tunnel_num_limit"], _ = beego.AppConfig.Bool("allow_tunnel_num_limit")
	s.Data["allow_local_proxy"], _ = beego.AppConfig.Bool("allow_local_proxy")
	s.Data["allow_user_change_username"], _ = beego.AppConfig.Bool("allow_user_change_username")
}

func (s *BaseController) display(tpl ...string) {
	s.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
	s.Data["version"] = version.VERSION
	s.Data["csp_nonce"] = GetCSPNonce(s.Ctx)
	var tplname string
	if s.Data["menu"] == nil {
		s.Data["menu"] = s.actionName
	}
	if len(tpl) > 0 {
		tplname = strings.Join([]string{tpl[0], "html"}, ".")
	} else {
		tplname = s.controllerName + "/" + s.actionName + ".html"
	}
	ip := s.Ctx.Request.Host
	s.Data["ip"] = common.GetIpByAddr(ip)
	s.Data["bridgeType"] = beego.AppConfig.DefaultString("bridge_type", "")
	if common.IsWindows() {
		s.Data["win"] = ".exe"
	}
	if server.Bridge != nil {
		s.Data["p"] = server.Bridge.TunnelPort
	}
	s.Data["proxyPort"] = beego.AppConfig.DefaultString("hostPort", "")
	s.Layout = "public/layout.html"
	s.TplName = tplname
}

func (s *BaseController) error() {
	s.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
	s.Data["version"] = version.VERSION
	s.Data["csp_nonce"] = GetCSPNonce(s.Ctx)
	if s.Data["menu"] == nil {
		s.Data["menu"] = ""
	}
	if s.Data["isAdmin"] == nil {
		s.Data["isAdmin"] = s.isAdminUser
	}
	s.Layout = "public/layout.html"
	s.TplName = "public/error.html"
}

func (s *BaseController) getIntNoErr(key string, def ...int) int {
	strv := s.Ctx.Input.Query(key)
	if len(strv) == 0 && len(def) > 0 {
		return def[0]
	}
	val, _ := strconv.Atoi(strv)
	return val
}

func (s *BaseController) getBoolNoErr(key string, def ...bool) bool {
	strv := s.Ctx.Input.Query(key)
	if len(strv) == 0 && len(def) > 0 {
		return def[0]
	}
	val, _ := strconv.ParseBool(strv)
	return val
}

func (s *BaseController) ajaxOk(str string) {
	s.Data["json"] = ajax(str, 1)
	_ = s.ServeJSON()
	s.StopRun()
}

func (s *BaseController) ajaxErr(str string) {
	s.Data["json"] = ajax(str, 0)
	_ = s.ServeJSON()
	s.StopRun()
}

func ajax(str string, status int) map[string]interface{} {
	return map[string]interface{}{
		"status": status,
		"msg":    str,
	}
}

func (s *BaseController) ajaxTable(list interface{}, cnt int, recordsTotal int, kwargs map[string]interface{}) {
	json := make(map[string]interface{})
	json["rows"] = list
	json["total"] = recordsTotal
	if kwargs != nil {
		for k, v := range kwargs {
			if v != nil {
				json[k] = v
			}
		}
	}
	s.Data["json"] = json
	_ = s.ServeJSON()
	s.StopRun()
}

func (s *BaseController) getAjaxParams() (start, limit int) {
	start = s.getIntNoErr("offset")
	limit = s.getIntNoErr("limit")
	if start < 0 {
		start = 0
	}
	if limit < 0 {
		limit = 0
	} else if limit > 1000 {
		limit = 1000
	}
	return start, limit
}

func (s *BaseController) setInfo(name string) {
	s.Data["name"] = name
}

func (s *BaseController) setType(name string) {
	s.Data["type"] = name
}

func (s *BaseController) checkUserAuth() {
	clientID, ok := s.currentClientIDVal()
	if !ok {
		s.abortUnauthorized()
		return
	}
	switch s.controllerName {
	case "client":
		switch s.actionName {
		case "list":
			return
		case "getclient", "edit":
			if id := s.getIntNoErr("id"); id != clientID {
				s.abortForbidden("forbidden")
				return
			}
		default:
			s.abortForbidden("forbidden")
			return
		}
	case "index":
		switch s.actionName {
		case "index", "systeminfo", "help", "tcp", "udp", "socks5", "http", "file", "secret", "p2p", "host":
			return
		case "all", "gettunnel", "hostlist", "add", "addhost":
			if reqCID := s.getIntNoErr("client_id"); reqCID != 0 && reqCID != clientID {
				s.abortForbidden("forbidden")
				return
			}
		case "getonetunnel", "edit", "stop", "del", "start":
			id := s.getIntNoErr("id")
			if id <= 0 {
				s.abortForbidden("forbidden")
				return
			}
			v, exists := file.GetDb().JsonDb.Tasks.Load(id)
			if !exists {
				s.abortForbidden("forbidden")
				return
			}
			t := v.(*file.Tunnel)
			if t.Client == nil || t.Client.Id != clientID {
				s.abortForbidden("forbidden")
				return
			}
			if s.actionName == "edit" && s.Ctx.Request.Method != http.MethodGet {
				if reqCID := s.getIntNoErr("client_id"); reqCID != 0 && reqCID != clientID {
					s.abortForbidden("forbidden")
					return
				}
			}
		case "gethost", "delhost", "edithost":
			id := s.getIntNoErr("id")
			if id <= 0 {
				s.abortForbidden("forbidden")
				return
			}
			v, exists := file.GetDb().JsonDb.Hosts.Load(id)
			if !exists {
				s.abortForbidden("forbidden")
				return
			}
			h := v.(*file.Host)
			if h.Client == nil || h.Client.Id != clientID {
				s.abortForbidden("forbidden")
				return
			}
			if s.actionName == "edithost" && s.Ctx.Request.Method != http.MethodGet {
				if reqCID := s.getIntNoErr("client_id"); reqCID != 0 && reqCID != clientID {
					s.abortForbidden("forbidden")
					return
				}
			}
		default:
			s.abortForbidden("forbidden")
			return
		}
	default:
		s.abortForbidden("forbidden")
		return
	}
}
