package controllers

import (
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/rate"
	"github.com/Ning0v0/NPS_Rebuild/server"
	beego "github.com/beego/beego/v2/server/web"
)

type ClientController struct {
	BaseController
}

func sanitizeClient(c *file.Client) *file.Client {
	if c == nil {
		return nil
	}
	return &file.Client{
		Cnf:             c.Cnf,
		Id:              c.Id,
		VerifyKey:       c.VerifyKey,
		Addr:            c.Addr,
		Remark:          c.Remark,
		Status:          c.Status,
		IsConnect:       c.IsConnect,
		RateLimit:       c.RateLimit,
		Flow:            c.Flow,
		Rate:            c.Rate,
		NoStore:         c.NoStore,
		NoDisplay:       c.NoDisplay,
		MaxConn:         c.MaxConn,
		NowConn:         c.NowConn,
		WebUserName:     c.WebUserName,
		WebPassword:     "",
		ConfigConnAllow: c.ConfigConnAllow,
		MaxTunnelNum:    c.MaxTunnelNum,
		Version:         c.Version,
	}
}

func (s *ClientController) List() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["menu"] = "client"
		s.SetInfo("client")
		s.display("client/list")
		return
	}
	start, length := s.GetAjaxParams()
	var clientId int
	if !s.IsAdmin() {
		clientId, _ = s.CurrentClientID()
	}
	rawList, cnt := server.GetClientList(start, length, s.getEscapeString("search"), s.getEscapeString("sort"), s.getEscapeString("order"), clientId)
	list := make([]*file.Client, 0, len(rawList))
	for _, c := range rawList {
		list = append(list, sanitizeClient(c))
	}
	cmd := make(map[string]interface{})
	ip := s.Ctx.Request.Host
	cmd["ip"] = common.GetIpByAddr(ip)
	cmd["bridgeType"] = beego.AppConfig.DefaultString("bridge_type", "")
	if server.Bridge != nil {
		cmd["bridgePort"] = server.Bridge.TunnelPort
	}
	s.AjaxTable(list, cnt, cnt, cmd)
}

// 添加客户端
func (s *ClientController) Add() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["menu"] = "client"
		s.SetInfo("add client")
		s.display()
		return
	}
	webPass := s.GetString("web_password")
	if webPass != "" {
		hashed, err := crypt.HashPassword(webPass)
		if err != nil {
			s.AjaxErr("failed to hash password")
			return
		}
		webPass = hashed
	}
	t := &file.Client{
		VerifyKey: s.getEscapeString("vkey"),
		Id:        int(file.GetDb().JsonDb.GetClientId()),
		Status:    true,
		Remark:    s.getEscapeString("remark"),
		Cnf: &file.Config{
			U:        s.getEscapeString("u"),
			P:        s.getEscapeString("p"),
			Compress: common.GetBoolByStr(s.getEscapeString("compress")),
			Crypt:    s.GetBoolNoErr("crypt"),
		},
		ConfigConnAllow: s.GetBoolNoErr("config_conn_allow"),
		RateLimit:       s.GetIntNoErr("rate_limit"),
		MaxConn:         s.GetIntNoErr("max_conn"),
		WebUserName:     s.getEscapeString("web_username"),
		WebPassword:     webPass,
		MaxTunnelNum:    s.GetIntNoErr("max_tunnel"),
		Flow: &file.Flow{
			ExportFlow: 0,
			InletFlow:  0,
			FlowLimit:  int64(s.GetIntNoErr("flow_limit")),
		},
	}
	if err := file.GetDb().NewClient(t); err != nil {
		s.AjaxErr(err.Error())
		return
	}
	s.AjaxOk("add success")
}

func (s *ClientController) GetClient() {
	if s.Ctx.Request.Method == "POST" {
		id := s.GetIntNoErr("id")
		if !s.IsAdmin() {
			if cid, ok := s.CurrentClientID(); !ok || id != cid {
				s.abortForbidden("forbidden")
				return
			}
		}
		data := make(map[string]interface{})
		if c, err := file.GetDb().GetClient(id); err != nil {
			data["code"] = 0
		} else {
			data["code"] = 1
			data["data"] = sanitizeClient(c)
		}
		s.Data["json"] = data
		s.ServeJSON()
	}
}

// 修改客户端
func (s *ClientController) Edit() {
	id := s.GetIntNoErr("id")
	if !s.IsAdmin() {
		if cid, ok := s.CurrentClientID(); !ok || id != cid {
			s.abortForbidden("forbidden")
			return
		}
	}
	if s.Ctx.Request.Method == "GET" {
		s.Data["menu"] = "client"
		if c, err := file.GetDb().GetClient(id); err != nil {
			s.error()
		} else {
			s.Data["c"] = sanitizeClient(c)
		}
		s.SetInfo("edit client")
		s.display()
		return
	}
	c, err := file.GetDb().GetClient(id)
	if err != nil {
		s.AjaxErr("client ID not found")
		return
	}
	webUserName := s.getEscapeString("web_username")
	if webUserName != "" {
		if webUserName == beego.AppConfig.DefaultString("web_username", "") || !file.GetDb().VerifyUserName(webUserName, c.Id) {
			s.AjaxErr("web login username duplicate, please reset")
			return
		}
	}
	if s.IsAdmin() {
		if !file.GetDb().VerifyVkey(s.getEscapeString("vkey"), c.Id) {
			s.AjaxErr("Vkey duplicate, please reset")
			return
		}
		c.VerifyKey = s.getEscapeString("vkey")
		c.Flow.FlowLimit = int64(s.GetIntNoErr("flow_limit"))
		c.RateLimit = s.GetIntNoErr("rate_limit")
		c.MaxConn = s.GetIntNoErr("max_conn")
		c.MaxTunnelNum = s.GetIntNoErr("max_tunnel")
	}
	c.Remark = s.getEscapeString("remark")
	c.Cnf.U = s.getEscapeString("u")
	c.Cnf.P = s.getEscapeString("p")
	c.Cnf.Compress = common.GetBoolByStr(s.getEscapeString("compress"))
	c.Cnf.Crypt = s.GetBoolNoErr("crypt")
	b, err := beego.AppConfig.Bool("allow_user_change_username")
	if s.IsAdmin() || (err == nil && b) {
		c.WebUserName = webUserName
	}
	if newPass := s.GetString("web_password"); newPass != "" {
		hashed, err := crypt.HashPassword(newPass)
		if err != nil {
			s.AjaxErr("failed to hash password")
			return
		}
		c.WebPassword = hashed
	}
	c.ConfigConnAllow = s.GetBoolNoErr("config_conn_allow")
	if c.Rate != nil {
		c.Rate.Stop()
	}
	if c.RateLimit > 0 {
		c.Rate = rate.NewRate(int64(c.RateLimit * 1024))
		c.Rate.Start()
	} else {
		c.Rate = rate.NewRate(int64(2 << 23))
		c.Rate.Start()
	}
	file.GetDb().JsonDb.StoreClientsToJsonFile()
	s.AjaxOk("save success")
}

// 更改状态
func (s *ClientController) ChangeStatus() {
	if !s.IsAdmin() {
		s.abortForbidden("forbidden")
		return
	}
	id := s.GetIntNoErr("id")
	if client, err := file.GetDb().GetClient(id); err == nil {
		client.Status = s.GetBoolNoErr("status")
		if !client.Status {
			server.DelClientConnect(client.Id)
		}
		s.AjaxOk("modified success")
		return
	}
	s.AjaxErr("modified fail")
}

// 删除客户端
func (s *ClientController) Del() {
	if !s.IsAdmin() {
		s.abortForbidden("forbidden")
		return
	}
	id := s.GetIntNoErr("id")
	if err := file.GetDb().DelClient(id); err != nil {
		s.AjaxErr("delete error")
		return
	}
	server.DelTunnelAndHostByClientId(id, false)
	server.DelClientConnect(id)
	s.AjaxOk("delete success")
}
