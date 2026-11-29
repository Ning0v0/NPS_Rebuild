package controllers

import (
	"strconv"

	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server"
	"github.com/Ning0v0/NPS_Rebuild/server/tool"

	beego "github.com/beego/beego/v2/server/web"
)

type IndexController struct {
	BaseController
}

func (s *IndexController) Index() {
	s.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
	s.Data["data"] = server.GetDashboardData()
	s.SetInfo("dashboard")
	s.display("index/index")
}

func (s *IndexController) Help() {
	s.SetInfo("about")
	s.display("index/help")
}

func (s *IndexController) Tcp() {
	s.SetInfo("tcp")
	s.SetType("tcp")
	s.display("index/list")
}

func (s *IndexController) Udp() {
	s.SetInfo("udp")
	s.SetType("udp")
	s.display("index/list")
}

func (s *IndexController) Socks5() {
	s.SetInfo("socks5")
	s.SetType("socks5")
	s.display("index/list")
}

func (s *IndexController) Http() {
	s.SetInfo("http proxy")
	s.SetType("httpProxy")
	s.display("index/list")
}

func (s *IndexController) File() {
	s.SetInfo("file server")
	s.SetType("file")
	s.display("index/list")
}

func (s *IndexController) Secret() {
	s.SetInfo("secret")
	s.SetType("secret")
	s.display("index/list")
}

func (s *IndexController) P2p() {
	s.SetInfo("p2p")
	s.SetType("p2p")
	s.display("index/list")
}

func (s *IndexController) Host() {
	s.SetInfo("host")
	s.SetType("hostServer")
	s.display("index/list")
}

func (s *IndexController) All() {
	s.Data["menu"] = "client"
	clientId := s.getEscapeString("client_id")
	if !s.IsAdmin() {
		if cid, ok := s.CurrentClientID(); ok {
			clientId = strconv.Itoa(cid)
		}
	}
	s.Data["client_id"] = clientId
	s.SetInfo("client id:" + clientId)
	s.display("index/list")
}

func (s *IndexController) GetTunnel() {
	start, length := s.GetAjaxParams()
	taskType := s.getEscapeString("type")
	clientId := s.GetIntNoErr("client_id")
	if !s.IsAdmin() {
		clientId, _ = s.CurrentClientID()
	}
	list, cnt := server.GetTunnel(start, length, taskType, clientId, s.getEscapeString("search"))
	s.AjaxTable(list, cnt, cnt, nil)
}

func (s *IndexController) Add() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["type"] = s.getEscapeString("type")
		s.Data["client_id"] = s.getEscapeString("client_id")
		s.SetInfo("add tunnel")
		s.display()
		return
	}
	clientId := s.GetIntNoErr("client_id")
	if !s.IsAdmin() {
		clientId, _ = s.CurrentClientID()
	}
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	allowMultiIP, _ := beego.AppConfig.Bool("allow_multi_ip")
	localProxy := allowLocalProxy && s.GetBoolNoErr("local_proxy")
	serverIP := ""
	if allowMultiIP {
		serverIP = s.getEscapeString("server_ip")
	}

	t := &file.Tunnel{
		Port:      s.GetIntNoErr("port"),
		ServerIp:  serverIP,
		Mode:      s.getEscapeString("type"),
		Target:    &file.Target{TargetStr: s.getEscapeString("target"), LocalProxy: localProxy},
		Id:        int(file.GetDb().JsonDb.GetTaskId()),
		Status:    true,
		Remark:    s.getEscapeString("remark"),
		Password:  s.getEscapeString("password"),
		LocalPath: s.getEscapeString("local_path"),
		StripPre:  s.getEscapeString("strip_pre"),
		Flow:      &file.Flow{},
	}
	if !tool.TestServerPort(t.Port, t.Mode) {
		s.AjaxErr("The port cannot be opened because it may has been occupied or is no longer allowed.")
		return
	}
	var err error
	if t.Client, err = file.GetDb().GetClient(clientId); err != nil {
		s.AjaxErr(err.Error())
		return
	}
	if t.Client.MaxTunnelNum != 0 && t.Client.GetTunnelNum() >= t.Client.MaxTunnelNum {
		s.AjaxErr("The number of tunnels exceeds the limit")
		return
	}
	if err := file.GetDb().NewTask(t); err != nil {
		s.AjaxErr(err.Error())
		return
	}
	if err := server.AddTask(t); err != nil {
		s.AjaxErr(err.Error())
		return
	}
	s.AjaxOk("add success")
}

func (s *IndexController) GetOneTunnel() {
	id := s.GetIntNoErr("id")
	data := make(map[string]interface{})
	if t, err := file.GetDb().GetTask(id); err != nil {
		data["code"] = 0
	} else {
		if !s.IsAdmin() {
			if cid, ok := s.CurrentClientID(); !ok || t.Client == nil || t.Client.Id != cid {
				s.abortForbidden("forbidden")
				return
			}
		}
		data["code"] = 1
		data["data"] = t
	}
	s.Data["json"] = data
	s.ServeJSON()
}

func (s *IndexController) Edit() {
	id := s.GetIntNoErr("id")
	if s.Ctx.Request.Method == "GET" {
		if t, err := file.GetDb().GetTask(id); err != nil {
			s.error()
		} else {
			if !s.IsAdmin() {
				if cid, ok := s.CurrentClientID(); !ok || t.Client == nil || t.Client.Id != cid {
					s.abortForbidden("forbidden")
					return
				}
			}
			s.Data["t"] = t
		}
		s.SetInfo("edit tunnel")
		s.display()
		return
	}
	t, err := file.GetDb().GetTask(id)
	if err != nil {
		s.AjaxErr("tunnel not found")
		return
	}
	clientId := s.GetIntNoErr("client_id")
	if !s.IsAdmin() {
		cid, ok := s.CurrentClientID()
		if !ok || t.Client == nil || t.Client.Id != cid {
			s.abortForbidden("forbidden")
			return
		}
		clientId = cid
	}
	if client, err := file.GetDb().GetClient(clientId); err != nil {
		s.AjaxErr("modified error,the client is not exist")
		return
	} else {
		t.Client = client
	}
	if s.GetIntNoErr("port") != t.Port {
		if !tool.TestServerPort(s.GetIntNoErr("port"), t.Mode) {
			s.AjaxErr("The port cannot be opened because it may has been occupied or is no longer allowed.")
			return
		}
		t.Port = s.GetIntNoErr("port")
	}
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	allowMultiIP, _ := beego.AppConfig.Bool("allow_multi_ip")
	if allowMultiIP {
		t.ServerIp = s.getEscapeString("server_ip")
	}
	t.Mode = s.getEscapeString("type")
	t.Target = &file.Target{TargetStr: s.getEscapeString("target")}
	t.Password = s.getEscapeString("password")
	t.Id = id
	t.LocalPath = s.getEscapeString("local_path")
	t.StripPre = s.getEscapeString("strip_pre")
	t.Remark = s.getEscapeString("remark")
	t.Target.LocalProxy = allowLocalProxy && s.GetBoolNoErr("local_proxy")
	file.GetDb().UpdateTask(t)
	_ = server.StopServer(t.Id)
	_ = server.StartTask(t.Id)
	s.AjaxOk("modified success")
}

func (s *IndexController) Stop() {
	id := s.GetIntNoErr("id")
	if err := server.StopServer(id); err != nil {
		s.AjaxErr("stop error")
		return
	}
	s.AjaxOk("stop success")
}

func (s *IndexController) Del() {
	id := s.GetIntNoErr("id")
	if err := server.DelTask(id); err != nil {
		s.AjaxErr("delete error")
		return
	}
	s.AjaxOk("delete success")
}

func (s *IndexController) Start() {
	id := s.GetIntNoErr("id")
	if err := server.StartTask(id); err != nil {
		s.AjaxErr("start error")
		return
	}
	s.AjaxOk("start success")
}

func (s *IndexController) HostList() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["client_id"] = s.getEscapeString("client_id")
		s.Data["menu"] = "host"
		s.SetInfo("host list")
		s.display("index/hlist")
		return
	}
	start, length := s.GetAjaxParams()
	clientId := s.GetIntNoErr("client_id")
	if !s.IsAdmin() {
		clientId, _ = s.CurrentClientID()
	}
	list, cnt := file.GetDb().GetHost(start, length, clientId, s.getEscapeString("search"))
	s.AjaxTable(list, cnt, cnt, nil)
}

func (s *IndexController) GetHost() {
	if s.Ctx.Request.Method == "POST" {
		data := make(map[string]interface{})
		if h, err := file.GetDb().GetHostById(s.GetIntNoErr("id")); err != nil {
			data["code"] = 0
		} else {
			if !s.IsAdmin() {
				if cid, ok := s.CurrentClientID(); !ok || h.Client == nil || h.Client.Id != cid {
					s.abortForbidden("forbidden")
					return
				}
			}
			data["data"] = h
			data["code"] = 1
		}
		s.Data["json"] = data
		s.ServeJSON()
	}
}

func (s *IndexController) DelHost() {
	id := s.GetIntNoErr("id")
	if err := file.GetDb().DelHost(id); err != nil {
		s.AjaxErr("delete error")
		return
	}
	s.AjaxOk("delete success")
}

func (s *IndexController) AddHost() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["client_id"] = s.getEscapeString("client_id")
		s.Data["menu"] = "host"
		s.SetInfo("add host")
		s.display("index/hadd")
		return
	}
	clientId := s.GetIntNoErr("client_id")
	if !s.IsAdmin() {
		clientId, _ = s.CurrentClientID()
	}
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	certFilePath := ""
	keyFilePath := ""
	if s.IsAdmin() {
		certFilePath = s.getEscapeString("cert_file_path")
		keyFilePath = s.getEscapeString("key_file_path")
	}
	h := &file.Host{
		Id:           int(file.GetDb().JsonDb.GetHostId()),
		Host:         s.getEscapeString("host"),
		Target:       &file.Target{TargetStr: s.getEscapeString("target"), LocalProxy: allowLocalProxy && s.GetBoolNoErr("local_proxy")},
		HeaderChange: s.getEscapeString("header"),
		HostChange:   s.getEscapeString("hostchange"),
		Remark:       s.getEscapeString("remark"),
		Location:     s.getEscapeString("location"),
		Flow:         &file.Flow{},
		Scheme:       s.getEscapeString("scheme"),
		KeyFilePath:  keyFilePath,
		CertFilePath: certFilePath,
	}
	var err error
	if h.Client, err = file.GetDb().GetClient(clientId); err != nil {
		s.AjaxErr("add error the client can not be found")
		return
	}
	if err := file.GetDb().NewHost(h); err != nil {
		s.AjaxErr("add fail" + err.Error())
		return
	}
	s.AjaxOk("add success")
}

func (s *IndexController) EditHost() {
	id := s.GetIntNoErr("id")
	if s.Ctx.Request.Method == "GET" {
		s.Data["menu"] = "host"
		if h, err := file.GetDb().GetHostById(id); err != nil {
			s.error()
		} else {
			if !s.IsAdmin() {
				if cid, ok := s.CurrentClientID(); !ok || h.Client == nil || h.Client.Id != cid {
					s.abortForbidden("forbidden")
					return
				}
			}
			s.Data["h"] = h
		}
		s.SetInfo("edit")
		s.display("index/hedit")
		return
	}
	h, err := file.GetDb().GetHostById(id)
	if err != nil {
		s.AjaxErr("host not found")
		return
	}
	clientId := s.GetIntNoErr("client_id")
	if !s.IsAdmin() {
		cid, ok := s.CurrentClientID()
		if !ok || h.Client == nil || h.Client.Id != cid {
			s.abortForbidden("forbidden")
			return
		}
		clientId = cid
	}
	if h.Host != s.getEscapeString("host") {
		tmpHost := new(file.Host)
		tmpHost.Host = s.getEscapeString("host")
		tmpHost.Location = s.getEscapeString("location")
		tmpHost.Scheme = s.getEscapeString("scheme")
		if file.GetDb().IsHostExist(tmpHost) {
			s.AjaxErr("host has exist")
			return
		}
	}
	if client, err := file.GetDb().GetClient(clientId); err != nil {
		s.AjaxErr("modified error,the client is not exist")
		return
	} else {
		h.Client = client
	}
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	h.Host = s.getEscapeString("host")
	h.Target = &file.Target{TargetStr: s.getEscapeString("target")}
	h.HeaderChange = s.getEscapeString("header")
	h.HostChange = s.getEscapeString("hostchange")
	h.Remark = s.getEscapeString("remark")
	h.Location = s.getEscapeString("location")
	h.Scheme = s.getEscapeString("scheme")
	if s.IsAdmin() {
		h.KeyFilePath = s.getEscapeString("key_file_path")
		h.CertFilePath = s.getEscapeString("cert_file_path")
	}
	h.Target.LocalProxy = allowLocalProxy && s.GetBoolNoErr("local_proxy")
	file.GetDb().JsonDb.StoreHostToJsonFile()
	s.AjaxOk("modified success")
}
