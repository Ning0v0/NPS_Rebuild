package controllers

import (
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/rate"
	"github.com/Ning0v0/NPS_Rebuild/server"
	beego "github.com/beego/beego/v2/server/web"
)

func nonNegative(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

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
		s.setInfo("client")
		s.display("client/list")
		return
	}
	start, length := s.getAjaxParams()
	var clientId int
	if !s.isAdmin() {
		clientId, _ = s.currentClientIDVal()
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
	s.ajaxTable(list, cnt, cnt, cmd)
}

func (s *ClientController) Add() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["menu"] = "client"
		s.setInfo("add client")
		s.display()
		return
	}
	webPass := s.GetString("web_password")
	if len(webPass) > 72 {
		s.ajaxErr("password length must not exceed 72 bytes")
		return
	}
	if webPass != "" {
		hashed, err := crypt.HashPassword(webPass)
		if err != nil {
			s.ajaxErr("failed to hash password")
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
			Crypt:    s.getBoolNoErr("crypt"),
		},
		ConfigConnAllow: s.getBoolNoErr("config_conn_allow"),
		RateLimit:       nonNegative(s.getIntNoErr("rate_limit")),
		MaxConn:         nonNegative(s.getIntNoErr("max_conn")),
		WebUserName:     s.getEscapeString("web_username"),
		WebPassword:     webPass,
		MaxTunnelNum:    nonNegative(s.getIntNoErr("max_tunnel")),
		Flow: &file.Flow{
			ExportFlow: 0,
			InletFlow:  0,
			FlowLimit:  int64(nonNegative(s.getIntNoErr("flow_limit"))),
		},
	}
	if err := file.GetDb().NewClient(t); err != nil {
		s.ajaxErr(err.Error())
		return
	}
	s.ajaxOk("add success")
}

func (s *ClientController) GetClient() {
	if s.Ctx.Request.Method == "POST" {
		id := s.getIntNoErr("id")
		if !s.isAdmin() {
			if cid, ok := s.currentClientIDVal(); !ok || id != cid {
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
		_ = s.ServeJSON()
	}
}

func (s *ClientController) Edit() {
	id := s.getIntNoErr("id")
	if !s.isAdmin() {
		if cid, ok := s.currentClientIDVal(); !ok || id != cid {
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
		s.setInfo("edit client")
		s.display()
		return
	}
	c, err := file.GetDb().GetClient(id)
	if err != nil {
		s.ajaxErr("client ID not found")
		return
	}
	webUserName := s.getEscapeString("web_username")
	if webUserName != "" {
		if webUserName == beego.AppConfig.DefaultString("web_username", "") || !file.GetDb().VerifyUserName(webUserName, c.Id) {
			s.ajaxErr("web login username duplicate, please reset")
			return
		}
	}
	if newPass := s.GetString("web_password"); len(newPass) > 72 {
		s.ajaxErr("password length must not exceed 72 bytes")
		return
	}
	if s.isAdmin() {
		newVkey := s.getEscapeString("vkey")
		if newVkey != "" {
			if !file.GetDb().VerifyVkey(newVkey, c.Id) {
				s.ajaxErr("Vkey duplicate, please reset")
				return
			}
			c.VerifyKey = newVkey
		}
		c.Flow.FlowLimit = int64(nonNegative(s.getIntNoErr("flow_limit")))
		c.RateLimit = nonNegative(s.getIntNoErr("rate_limit"))
		c.MaxConn = nonNegative(s.getIntNoErr("max_conn"))
		c.MaxTunnelNum = nonNegative(s.getIntNoErr("max_tunnel"))
		c.ConfigConnAllow = s.getBoolNoErr("config_conn_allow")
	}
	c.Remark = s.getEscapeString("remark")
	c.Cnf.U = s.getEscapeString("u")
	c.Cnf.P = s.getEscapeString("p")
	c.Cnf.Compress = common.GetBoolByStr(s.getEscapeString("compress"))
	c.Cnf.Crypt = s.getBoolNoErr("crypt")
	b, err := beego.AppConfig.Bool("allow_user_change_username")
	if s.isAdmin() || (err == nil && b) {
		c.WebUserName = webUserName
	}
	if newPass := s.GetString("web_password"); newPass != "" {
		hashed, err := crypt.HashPassword(newPass)
		if err != nil {
			s.ajaxErr("failed to hash password")
			return
		}
		c.WebPassword = hashed
	}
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
	s.ajaxOk("save success")
}

func (s *ClientController) ChangeStatus() {
	if !s.isAdmin() {
		s.abortForbidden("forbidden")
		return
	}
	id := s.getIntNoErr("id")
	if client, err := file.GetDb().GetClient(id); err == nil {
		client.Status = s.getBoolNoErr("status")
		if !client.Status {
			server.DelClientConnect(client.Id)
		}
		file.GetDb().JsonDb.StoreClientsToJsonFile()
		s.ajaxOk("modified success")
		return
	}
	s.ajaxErr("modified fail")
}

func (s *ClientController) Del() {
	if !s.isAdmin() {
		s.abortForbidden("forbidden")
		return
	}
	id := s.getIntNoErr("id")
	if err := file.GetDb().DelClient(id); err != nil {
		s.ajaxErr("delete error")
		return
	}
	server.DelTunnelAndHostByClientId(id, false)
	server.DelClientConnect(id)
	s.ajaxOk("delete success")
}
