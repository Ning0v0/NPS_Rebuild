package controllers

import (
	"net"
	"strconv"
	"strings"

	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server"
	"github.com/Ning0v0/NPS_Rebuild/server/tool"

	beego "github.com/beego/beego/v2/server/web"
)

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

func (s *IndexController) GetTunnel() {
	start, length := s.getAjaxParams()
	taskType := s.GetString("type")
	clientId := s.getIntNoErr("client_id")
	if !s.isAdmin() {
		clientId, _ = s.currentClientIDVal()
	}
	list, cnt := server.GetTunnel(start, length, taskType, clientId, s.GetString("search"))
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
	localProxy := allowLocalProxy && s.getBoolNoErr("local_proxy")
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
	if t.Client.MaxTunnelNum != 0 && t.Client.GetTunnelNum() >= t.Client.MaxTunnelNum {
		s.ajaxErr("The number of tunnels exceeds the limit")
		return
	}
	if err := file.GetDb().NewTask(t); err != nil {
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
		data["data"] = t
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
			s.Data["t"] = t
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
	clientId := s.getIntNoErr("client_id")
	if !s.isAdmin() {
		cid, ok := s.currentClientIDVal()
		if !ok || t.Client == nil || t.Client.Id != cid {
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
	t.RLock()
	oldClient := t.Client
	t.RUnlock()
	if (oldClient == nil || oldClient.Id != client.Id) && client.MaxTunnelNum != 0 && client.GetTunnelNum() >= client.MaxTunnelNum {
		s.ajaxErr("The number of tunnels exceeds the limit")
		return
	}
	newPort := s.getIntNoErr("port")
	// Validate port against newMode whenever port changes OR mode changes (prevents secret->tcp allow_ports bypass).
	if newPort != t.Port || newMode != t.Mode {
		if !tool.TestServerPort(newPort, newMode) {
			s.ajaxErr("The port cannot be opened because it may has been occupied or is no longer allowed.")
			return
		}
	}
	newPassword := s.GetString("password")
	if (newMode == "secret" || newMode == "p2p") && !file.GetDb().VerifySecretPassword(newPassword, id) {
		s.ajaxErr("secret/p2p password must be non-empty and unique")
		return
	}
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	allowMultiIP, _ := beego.AppConfig.Bool("allow_multi_ip")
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

	_ = server.StopServer(t.Id)

	t.Lock()
	t.Client = client
	t.Port = newPort
	if allowMultiIP {
		t.ServerIp = newServerIP
	}
	t.Mode = newMode
	t.Target = &file.Target{
		TargetStr:  s.GetString("target"),
		LocalProxy: allowLocalProxy && s.getBoolNoErr("local_proxy"),
	}
	t.Password = newPassword
	t.Id = id
	t.LocalPath = s.GetString("local_path")
	t.StripPre = s.GetString("strip_pre")
	t.Remark = s.GetString("remark")
	t.Status = wasRunning
	t.Unlock()

	_ = file.GetDb().UpdateTask(t)
	if wasRunning {
		if err := server.StartTask(t.Id); err != nil {
			t.Lock()
			t.Status = false
			t.Unlock()
			_ = file.GetDb().UpdateTask(t)
			s.ajaxErr("modified saved, but failed to restart task: " + err.Error())
			return
		}
	}
	s.ajaxOk("modified success")
}

func (s *IndexController) Stop() {
	id := s.getIntNoErr("id")
	if err := server.StopServer(id); err != nil {
		s.ajaxErr("stop error")
		return
	}
	s.ajaxOk("stop success")
}

func (s *IndexController) Del() {
	id := s.getIntNoErr("id")
	if err := server.DelTask(id); err != nil {
		s.ajaxErr("delete error")
		return
	}
	s.ajaxOk("delete success")
}

func (s *IndexController) Start() {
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
	list, cnt := file.GetDb().GetHost(start, length, clientId, s.GetString("search"))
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
			data["data"] = h
			data["code"] = 1
		}
		s.Data["json"] = data
		_ = s.ServeJSON()
	}
}

func (s *IndexController) DelHost() {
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
		Target:       &file.Target{TargetStr: s.GetString("target"), LocalProxy: allowLocalProxy && s.getBoolNoErr("local_proxy")},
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
	if err := file.GetDb().NewHost(h); err != nil {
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
			s.Data["h"] = h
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
	clientId := s.getIntNoErr("client_id")
	if !s.isAdmin() {
		cid, ok := s.currentClientIDVal()
		if !ok || h.Client == nil || h.Client.Id != cid {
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
	tmpHost := &file.Host{
		Id:       h.Id,
		Host:     newHost,
		Location: newLocation,
		Scheme:   newScheme,
	}
	if file.GetDb().IsHostExist(tmpHost) {
		s.ajaxErr("host has exist")
		return
	}
	client, err := file.GetDb().GetClient(clientId)
	if err != nil {
		s.ajaxErr("modified error,the client is not exist")
		return
	}
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	h.Lock()
	h.Client = client
	h.Host = newHost
	h.Target = &file.Target{
		TargetStr:  s.GetString("target"),
		LocalProxy: allowLocalProxy && s.getBoolNoErr("local_proxy"),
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
	h.Unlock()
	file.GetDb().JsonDb.StoreHostToJsonFile()
	s.ajaxOk("modified success")
}
