package controllers

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server"
	"github.com/Ning0v0/NPS_Rebuild/server/tool"

	beego "github.com/beego/beego/v2/server/web"
)

const (
	maxChangePassFailsPerMin = 10
	maxTrackedChangePassIPs  = 10000
)

var (
	changePassCfgMu sync.Mutex
	changePassLimit = common.NewIPRateLimiter(maxChangePassFailsPerMin, time.Minute, maxTrackedChangePassIPs)
)

func allowChangePassAttempt(ip string, now time.Time) bool {
	return !changePassLimit.IsBlocked(ip, now)
}

func recordChangePassFailure(ip string, now time.Time) {
	changePassLimit.RecordFailure(ip, now)
}

func clearChangePassFailure(ip string) {
	changePassLimit.Clear(ip)
}

var allowedTunnelModes = map[string]bool{
	"tcp":       true,
	"udp":       true,
	"socks5":    true,
	"httpProxy": true,
	"secret":    true,
	"p2p":       true,
	"file":      true,
}

func isAllowedTunnelMode(mode string) bool {
	return allowedTunnelModes[mode]
}

type IndexController struct {
	BaseController
}

func (s *IndexController) Index() {
	s.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
	if s.isAdmin() {
		s.Data["data"] = server.GetDashboardData()
	} else {
		cid, _ := s.currentClientIDVal()
		s.Data["data"] = server.GetUserDashboardData(cid)
	}
	s.setInfo("dashboard")
	s.display("index/index")
}

// SystemInfo returns live dashboard metrics as JSON for dynamic UI polling.
func (s *IndexController) SystemInfo() {
	if s.Ctx.Request.Method != http.MethodGet {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "method not allowed"}
		_ = s.ServeJSON()
		return
	}
	s.Ctx.Output.Header("Cache-Control", "no-store")
	if s.isAdmin() {
		s.Data["json"] = server.GetDashboardData()
	} else {
		cid, _ := s.currentClientIDVal()
		s.Data["json"] = server.GetUserDashboardData(cid)
	}
	_ = s.ServeJSON()
}

// ChangePassword allows an authenticated admin browser session (over HTTPS) to update
// the server admin web_password and persist its bcrypt hash to nps.conf.
func (s *IndexController) ChangePassword() {
	if s.apiAuthed || !s.isAdmin() {
		s.abortForbidden("forbidden")
		return
	}
	if !IsRequestHTTPS(s.Ctx.Request) {
		rejectInsecureHTTP(&s.Controller)
		return
	}
	if s.Ctx.Request.Method == http.MethodGet {
		s.Data["menu"] = "changepassword"
		s.Data["web_username"] = beego.AppConfig.DefaultString("web_username", "")
		s.setInfo("change password")
		s.display("index/changepassword")
		return
	}
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		s.ajaxErr("method not allowed")
		return
	}
	ip := resolveClientIP(s.Ctx.Request)
	now := time.Now()
	if !allowChangePassAttempt(ip, now) {
		s.Ctx.Output.SetStatus(http.StatusTooManyRequests)
		s.ajaxErr("too many failed attempts, please try again later")
		return
	}

	oldPass := s.GetString("old_password")
	newPass := s.GetString("new_password")
	confirmPass := s.GetString("confirm_password")

	if len(newPass) < 6 {
		s.ajaxErr("password must be at least 6 characters")
		return
	}
	if len(newPass) > 72 {
		s.ajaxErr("password length must not exceed 72 bytes")
		return
	}
	if !crypt.ConstantTimeEqual(newPass, confirmPass) {
		s.ajaxErr("passwords do not match")
		return
	}

	changePassCfgMu.Lock()
	defer changePassCfgMu.Unlock()

	cfgPass := beego.AppConfig.DefaultString("web_password", "")
	if cfgPass != "" && !crypt.CheckPassword(cfgPass, oldPass) {
		recordChangePassFailure(ip, now)
		s.ajaxErr("current password is incorrect")
		return
	}

	hashed, err := crypt.HashPassword(newPass)
	if err != nil {
		s.ajaxErr("failed to hash password")
		return
	}
	cfgPath := common.GetActiveConfigPath()
	if err := common.UpdateConfigKey(cfgPath, "web_password", hashed); err != nil {
		s.ajaxErr("failed to save config: " + err.Error())
		return
	}
	_ = beego.AppConfig.Set("web_password", hashed)
	bumpAdminSessionEpoch()
	clearChangePassFailure(ip)
	safeDestroySession(&s.Controller)
	s.ajaxOk("password changed successfully")
}

func (s *IndexController) Help() {
	s.setInfo("about")
	s.display("index/help")
}

func (s *IndexController) Tcp() {
	s.setInfo("tcp")
	s.setType("tcp")
	s.display("index/list")
}

func (s *IndexController) Udp() {
	s.setInfo("udp")
	s.setType("udp")
	s.display("index/list")
}

func (s *IndexController) Socks5() {
	s.setInfo("socks5")
	s.setType("socks5")
	s.display("index/list")
}

func (s *IndexController) Http() {
	s.setInfo("http proxy")
	s.setType("httpProxy")
	s.display("index/list")
}

func (s *IndexController) File() {
	s.setInfo("file server")
	s.setType("file")
	s.display("index/list")
}

func (s *IndexController) Secret() {
	s.setInfo("secret")
	s.setType("secret")
	s.display("index/list")
}

func (s *IndexController) P2p() {
	s.setInfo("p2p")
	s.setType("p2p")
	s.display("index/list")
}

func (s *IndexController) Host() {
	s.setInfo("host")
	s.setType("hostServer")
	s.display("index/list")
}

func (s *IndexController) All() {
	s.Data["menu"] = "client"
	clientId := s.GetString("client_id")
	if !s.isAdmin() {
		if cid, ok := s.currentClientIDVal(); ok {
			clientId = strconv.Itoa(cid)
		}
	}
	s.Data["client_id"] = clientId
	s.setInfo("client id:" + clientId)
	s.display("index/list")
}

func sanitizeFlow(f *file.Flow) *file.Flow {
	if f == nil {
		return nil
	}
	in, out := f.Snapshot()
	f.RLock()
	limit := f.FlowLimit
	f.RUnlock()
	return &file.Flow{
		InletFlow:  in,
		ExportFlow: out,
		FlowLimit:  limit,
	}
}

func sanitizeTarget(tgt *file.Target) *file.Target {
	if tgt == nil {
		return nil
	}
	tgt.RLock()
	str := tgt.TargetStr
	lp := tgt.LocalProxy
	arr := append([]string(nil), tgt.TargetArr...)
	tgt.RUnlock()
	return &file.Target{
		TargetStr:  str,
		TargetArr:  arr,
		LocalProxy: lp,
	}
}

func sanitizeTunnel(t *file.Tunnel) *file.Tunnel {
	if t == nil {
		return nil
	}
	t.RLock()
	cp := &file.Tunnel{
		Id:         t.Id,
		Port:       t.Port,
		ServerIp:   t.ServerIp,
		Mode:       t.Mode,
		Status:     t.Status,
		RunStatus:  t.RunStatus,
		Client:     sanitizeClient(t.Client),
		Ports:      t.Ports,
		Flow:       sanitizeFlow(t.Flow),
		Password:   t.Password,
		Remark:     t.Remark,
		TargetAddr: t.TargetAddr,
		NoStore:    t.NoStore,
		LocalPath:  t.LocalPath,
		StripPre:   t.StripPre,
		Target:     sanitizeTarget(t.Target),
	}
	t.RUnlock()
	return cp
}

func sanitizeHost(h *file.Host) *file.Host {
	if h == nil {
		return nil
	}
	h.RLock()
	cp := &file.Host{
		Id:           h.Id,
		Host:         h.Host,
		HeaderChange: h.HeaderChange,
		HostChange:   h.HostChange,
		Location:     h.Location,
		Remark:       h.Remark,
		Scheme:       h.Scheme,
		CertFilePath: h.CertFilePath,
		KeyFilePath:  h.KeyFilePath,
		NoStore:      h.NoStore,
		IsClose:      h.IsClose,
		Flow:         sanitizeFlow(h.Flow),
		Client:       sanitizeClient(h.Client),
		Target:       sanitizeTarget(h.Target),
	}
	h.RUnlock()
	return cp
}

func (s *IndexController) GetTunnel() {
	start, length := s.getAjaxParams()
	taskType := s.GetString("type")
	clientId := s.getIntNoErr("client_id")
	if !s.isAdmin() {
		clientId, _ = s.currentClientIDVal()
	}
	rawList, cnt := server.GetTunnel(start, length, taskType, clientId, s.GetString("search"))
	list := make([]*file.Tunnel, 0, len(rawList))
	for _, t := range rawList {
		list = append(list, sanitizeTunnel(t))
	}
	s.ajaxTable(list, cnt, cnt, nil)
}

func (s *IndexController) Add() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["type"] = s.GetString("type")
		s.Data["client_id"] = s.GetString("client_id")
		s.setInfo("add tunnel")
		s.display()
		return
	}
	mode := s.GetString("type")
	if !isAllowedTunnelMode(mode) {
		s.ajaxErr("invalid tunnel mode")
		return
	}
	clientId := s.getIntNoErr("client_id")
	if !s.isAdmin() {
		clientId, _ = s.currentClientIDVal()
	}
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	allowMultiIP, _ := beego.AppConfig.Bool("allow_multi_ip")
	reqLocalProxy := s.getBoolNoErr("local_proxy")
	if reqLocalProxy && !s.isAdmin() {
		s.abortForbidden("local_proxy requires admin privilege")
		return
	}
	localProxy := allowLocalProxy && s.isAdmin() && reqLocalProxy
	serverIP := ""
	if allowMultiIP {
		serverIP = strings.TrimSpace(s.GetString("server_ip"))
		if serverIP != "" && net.ParseIP(serverIP) == nil {
			s.ajaxErr("invalid server IP")
			return
		}
	}

	t := &file.Tunnel{
		Port:      s.getIntNoErr("port"),
		ServerIp:  serverIP,
		Mode:      mode,
		Target:    &file.Target{TargetStr: s.GetString("target"), LocalProxy: localProxy},
		Id:        int(file.GetDb().JsonDb.GetTaskId()),
		Status:    true,
		Remark:    s.GetString("remark"),
		Password:  s.GetString("password"),
		LocalPath: s.GetString("local_path"),
		StripPre:  s.GetString("strip_pre"),
		Flow:      &file.Flow{},
	}
	if !tool.TestServerPort(t.Port, t.Mode) {
		s.ajaxErr("The port cannot be opened because it may has been occupied or is no longer allowed.")
		return
	}
	var err error
	if t.Client, err = file.GetDb().GetClient(clientId); err != nil {
		s.ajaxErr(err.Error())
		return
	}
	if err := file.GetDb().NewTaskWithQuota(t); err != nil {
		s.ajaxErr(err.Error())
		return
	}
	if err := server.AddTask(t); err != nil {
		_ = file.GetDb().DelTask(t.Id)
		s.ajaxErr(err.Error())
		return
	}
	s.ajaxOk("add success")
}

func (s *IndexController) GetOneTunnel() {
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		s.ajaxErr("method not allowed")
		return
	}
	id := s.getIntNoErr("id")
	data := make(map[string]interface{})
	if t, err := file.GetDb().GetTask(id); err != nil {
		data["code"] = 0
	} else {
		if !s.isAdmin() {
			if cid, ok := s.currentClientIDVal(); !ok || t.Client == nil || t.Client.Id != cid {
				s.abortForbidden("forbidden")
				return
			}
		}
		data["code"] = 1
		data["data"] = sanitizeTunnel(t)
	}
	s.Data["json"] = data
	_ = s.ServeJSON()
}

func (s *IndexController) Edit() {
	id := s.getIntNoErr("id")
	if s.Ctx.Request.Method == "GET" {
		if t, err := file.GetDb().GetTask(id); err != nil {
			s.error()
			return
		} else {
			if !s.isAdmin() {
				if cid, ok := s.currentClientIDVal(); !ok || t.Client == nil || t.Client.Id != cid {
					s.abortForbidden("forbidden")
					return
				}
			}
			t.Lock()
			if t.Target == nil {
				t.Target = &file.Target{}
			}
			t.Unlock()
			s.Data["t"] = sanitizeTunnel(t)
		}
		s.setInfo("edit tunnel")
		s.display()
		return
	}
	t, err := file.GetDb().GetTask(id)
	if err != nil {
		s.ajaxErr("tunnel not found")
		return
	}
	newMode := s.GetString("type")
	if !isAllowedTunnelMode(newMode) {
		s.ajaxErr("invalid tunnel mode")
		return
	}
	t.RLock()
	oldClient := t.Client
	oldPort := t.Port
	oldMode := t.Mode
	t.RUnlock()
	clientId := s.getIntNoErr("client_id")
	if !s.isAdmin() {
		cid, ok := s.currentClientIDVal()
		if !ok || oldClient == nil || oldClient.Id != cid {
			s.abortForbidden("forbidden")
			return
		}
		clientId = cid
	}
	client, err := file.GetDb().GetClient(clientId)
	if err != nil {
		s.ajaxErr("modified error,the client is not exist")
		return
	}
	newPort := s.getIntNoErr("port")
	// Validate port against newMode whenever port changes OR mode changes (prevents secret->tcp allow_ports bypass).
	if newPort != oldPort || newMode != oldMode {
		if !tool.TestServerPort(newPort, newMode) {
			s.ajaxErr("The port cannot be opened because it may has been occupied or is no longer allowed.")
			return
		}
	}
	newPassword := s.GetString("password")
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	allowMultiIP, _ := beego.AppConfig.Bool("allow_multi_ip")
	reqLocalProxy := s.getBoolNoErr("local_proxy")
	if reqLocalProxy && !s.isAdmin() {
		s.abortForbidden("local_proxy requires admin privilege")
		return
	}
	newServerIP := ""
	if allowMultiIP {
		newServerIP = strings.TrimSpace(s.GetString("server_ip"))
		if newServerIP != "" && net.ParseIP(newServerIP) == nil {
			s.ajaxErr("invalid server IP")
			return
		}
	}

	t.RLock()
	wasRunning := t.Status
	t.RUnlock()

	if err := file.GetDb().EditTaskAtomic(t, client, newMode, newPassword, func(t *file.Tunnel) {
		t.Client = client
		t.Port = newPort
		if allowMultiIP {
			t.ServerIp = newServerIP
		}
		t.Mode = newMode
		t.Target = &file.Target{
			TargetStr:  s.GetString("target"),
			LocalProxy: allowLocalProxy && s.isAdmin() && reqLocalProxy,
		}
		t.Password = newPassword
		t.Id = id
		t.LocalPath = s.GetString("local_path")
		t.StripPre = s.GetString("strip_pre")
		t.Remark = s.GetString("remark")
		t.Status = wasRunning
	}); err != nil {
		s.ajaxErr(err.Error())
		return
	}

	if wasRunning {
		_ = server.StopServer(t.Id)
		if err := server.StartTask(t.Id); err != nil {
			t.Lock()
			t.Status = false
			t.Unlock()
			_ = file.GetDb().UpdateTask(t)
			s.ajaxErr("modified saved, but failed to restart task: " + err.Error())
			return
		}
	} else if _, running := server.RunList.Load(t.Id); running {
		_ = server.StopServer(t.Id)
	}
	s.ajaxOk("modified success")
}

func (s *IndexController) Stop() {
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		s.ajaxErr("method not allowed")
		return
	}
	id := s.getIntNoErr("id")
	if err := server.StopServer(id); err != nil {
		s.ajaxErr("stop error")
		return
	}
	s.ajaxOk("stop success")
}

func (s *IndexController) Del() {
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		s.ajaxErr("method not allowed")
		return
	}
	id := s.getIntNoErr("id")
	if err := server.DelTask(id); err != nil {
		s.ajaxErr("delete error")
		return
	}
	s.ajaxOk("delete success")
}

func (s *IndexController) Start() {
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		s.ajaxErr("method not allowed")
		return
	}
	id := s.getIntNoErr("id")
	if err := server.StartTask(id); err != nil {
		s.ajaxErr("start error")
		return
	}
	s.ajaxOk("start success")
}

func (s *IndexController) HostList() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["client_id"] = s.GetString("client_id")
		s.Data["menu"] = "host"
		s.setInfo("host list")
		s.display("index/hlist")
		return
	}
	start, length := s.getAjaxParams()
	clientId := s.getIntNoErr("client_id")
	if !s.isAdmin() {
		clientId, _ = s.currentClientIDVal()
	}
	rawList, cnt := file.GetDb().GetHost(start, length, clientId, s.GetString("search"))
	list := make([]*file.Host, 0, len(rawList))
	for _, h := range rawList {
		list = append(list, sanitizeHost(h))
	}
	s.ajaxTable(list, cnt, cnt, nil)
}

func (s *IndexController) GetHost() {
	if s.Ctx.Request.Method == "POST" {
		data := make(map[string]interface{})
		if h, err := file.GetDb().GetHostById(s.getIntNoErr("id")); err != nil {
			data["code"] = 0
		} else {
			if !s.isAdmin() {
				if cid, ok := s.currentClientIDVal(); !ok || h.Client == nil || h.Client.Id != cid {
					s.abortForbidden("forbidden")
					return
				}
			}
			data["data"] = sanitizeHost(h)
			data["code"] = 1
		}
		s.Data["json"] = data
		_ = s.ServeJSON()
	}
}

func (s *IndexController) DelHost() {
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		s.ajaxErr("method not allowed")
		return
	}
	id := s.getIntNoErr("id")
	if err := file.GetDb().DelHost(id); err != nil {
		s.ajaxErr("delete error")
		return
	}
	s.ajaxOk("delete success")
}

func (s *IndexController) AddHost() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["client_id"] = s.GetString("client_id")
		s.Data["menu"] = "host"
		s.setInfo("add host")
		s.display("index/hadd")
		return
	}
	hostPattern := strings.TrimSpace(s.GetString("host"))
	if !file.IsValidHostPattern(hostPattern) {
		s.ajaxErr("invalid host pattern")
		return
	}
	if !s.isAdmin() && strings.Contains(hostPattern, "*") {
		s.abortForbidden("wildcard hosts require admin privilege")
		return
	}
	clientId := s.getIntNoErr("client_id")
	if !s.isAdmin() {
		clientId, _ = s.currentClientIDVal()
	}
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	reqLocalProxy := s.getBoolNoErr("local_proxy")
	if reqLocalProxy && !s.isAdmin() {
		s.abortForbidden("local_proxy requires admin privilege")
		return
	}
	certFilePath := ""
	keyFilePath := ""
	if s.isAdmin() {
		certFilePath = s.GetString("cert_file_path")
		keyFilePath = s.GetString("key_file_path")
	}
	scheme := strings.TrimSpace(s.GetString("scheme"))
	if scheme == "" {
		scheme = "all"
	}
	if scheme != "all" && scheme != "http" && scheme != "https" {
		s.ajaxErr("invalid scheme")
		return
	}
	h := &file.Host{
		Id:           int(file.GetDb().JsonDb.GetHostId()),
		Host:         hostPattern,
		Target:       &file.Target{TargetStr: s.GetString("target"), LocalProxy: allowLocalProxy && s.isAdmin() && reqLocalProxy},
		HeaderChange: s.GetString("header"),
		HostChange:   s.GetString("hostchange"),
		Remark:       s.GetString("remark"),
		Location:     file.NormalizeLocation(s.GetString("location")),
		Flow:         &file.Flow{},
		Scheme:       scheme,
		KeyFilePath:  keyFilePath,
		CertFilePath: certFilePath,
	}
	var err error
	if h.Client, err = file.GetDb().GetClient(clientId); err != nil {
		s.ajaxErr("add error the client can not be found")
		return
	}
	if err := file.GetDb().NewHostWithQuota(h); err != nil {
		s.ajaxErr("add fail" + err.Error())
		return
	}
	s.ajaxOk("add success")
}

func (s *IndexController) EditHost() {
	id := s.getIntNoErr("id")
	if s.Ctx.Request.Method == "GET" {
		s.Data["menu"] = "host"
		if h, err := file.GetDb().GetHostById(id); err != nil {
			s.error()
			return
		} else {
			if !s.isAdmin() {
				if cid, ok := s.currentClientIDVal(); !ok || h.Client == nil || h.Client.Id != cid {
					s.abortForbidden("forbidden")
					return
				}
			}
			h.Lock()
			if h.Target == nil {
				h.Target = &file.Target{}
			}
			h.Unlock()
			s.Data["h"] = sanitizeHost(h)
		}
		s.setInfo("edit")
		s.display("index/hedit")
		return
	}
	h, err := file.GetDb().GetHostById(id)
	if err != nil {
		s.ajaxErr("host not found")
		return
	}
	h.RLock()
	oldHostClient := h.Client
	h.RUnlock()
	clientId := s.getIntNoErr("client_id")
	if !s.isAdmin() {
		cid, ok := s.currentClientIDVal()
		if !ok || oldHostClient == nil || oldHostClient.Id != cid {
			s.abortForbidden("forbidden")
			return
		}
		clientId = cid
	}
	newHost := strings.TrimSpace(s.GetString("host"))
	newLocation := file.NormalizeLocation(s.GetString("location"))
	newScheme := strings.TrimSpace(s.GetString("scheme"))
	if newScheme == "" {
		newScheme = "all"
	}
	if newScheme != "all" && newScheme != "http" && newScheme != "https" {
		s.ajaxErr("invalid scheme")
		return
	}
	if !file.IsValidHostPattern(newHost) {
		s.ajaxErr("invalid host pattern")
		return
	}
	if !s.isAdmin() && strings.Contains(newHost, "*") {
		s.abortForbidden("wildcard hosts require admin privilege")
		return
	}
	client, err := file.GetDb().GetClient(clientId)
	if err != nil {
		s.ajaxErr("modified error,the client is not exist")
		return
	}
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	reqLocalProxy := s.getBoolNoErr("local_proxy")
	if reqLocalProxy && !s.isAdmin() {
		s.abortForbidden("local_proxy requires admin privilege")
		return
	}
	if err := file.GetDb().EditHostAtomic(h, client, newHost, newLocation, newScheme, func(h *file.Host) {
		h.Client = client
		h.Host = newHost
		h.Target = &file.Target{
			TargetStr:  s.GetString("target"),
			LocalProxy: allowLocalProxy && s.isAdmin() && reqLocalProxy,
		}
		h.HeaderChange = s.GetString("header")
		h.HostChange = s.GetString("hostchange")
		h.Remark = s.GetString("remark")
		h.Location = newLocation
		h.Scheme = newScheme
		if s.isAdmin() {
			h.KeyFilePath = s.GetString("key_file_path")
			h.CertFilePath = s.GetString("cert_file_path")
		}
	}); err != nil {
		s.ajaxErr(err.Error())
		return
	}
	s.ajaxOk("modified success")
}
