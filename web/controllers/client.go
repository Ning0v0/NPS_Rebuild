package controllers

import (
	"net/http"
	"strings"
	"sync/atomic"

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
	c.RLock()
	defer c.RUnlock()
	var cnfCopy *file.Config
	if c.Cnf != nil {
		cp := *c.Cnf
		cnfCopy = &cp
	}
	var flowCopy *file.Flow
	if c.Flow != nil {
		in, out := c.Flow.Snapshot()
		c.Flow.RLock()
		limit := c.Flow.FlowLimit
		c.Flow.RUnlock()
		flowCopy = &file.Flow{
			InletFlow:  in,
			ExportFlow: out,
			FlowLimit:  limit,
		}
	}
	return &file.Client{
		Cnf:             cnfCopy,
		Id:              c.Id,
		VerifyKey:       c.VerifyKey,
		Addr:            c.Addr,
		Remark:          c.Remark,
		Status:          c.Status,
		IsConnect:       c.IsConnect,
		RateLimit:       c.RateLimit,
		Flow:            flowCopy,
		Rate:            c.Rate,
		NoStore:         c.NoStore,
		NoDisplay:       c.NoDisplay,
		MaxConn:         c.MaxConn,
		NowConn:         atomic.LoadInt32(&c.NowConn),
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
	rawList, cnt := server.GetClientList(start, length, s.GetString("search"), s.GetString("sort"), s.GetString("order"), clientId)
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

func validateWebUsername(raw string, clientID int) (string, string) {
	trimmed := strings.TrimSpace(raw)
	if raw != "" && trimmed == "" {
		return "", "web login username cannot be whitespace only"
	}
	if trimmed == "" {
		return "", ""
	}
	if len(trimmed) > 64 {
		return "", "username length must not exceed 64 characters"
	}
	if trimmed == "user" || trimmed == beego.AppConfig.DefaultString("web_username", "") {
		return "", "web login username is reserved, please reset"
	}
	if !file.GetDb().VerifyUserName(trimmed, clientID) {
		return "", "web login username duplicate, please reset"
	}
	return trimmed, ""
}

func (s *ClientController) Add() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["menu"] = "client"
		s.setInfo("add client")
		s.display()
		return
	}
	webUserName, errMsg := validateWebUsername(s.GetString("web_username"), 0)
	if errMsg != "" {
		s.ajaxErr(errMsg)
		return
	}
	webPass := s.GetString("web_password")
	if webPass != "" && len(webPass) < minPasswordLength {
		s.ajaxErr("password must be at least 6 characters")
		return
	}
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
		VerifyKey: s.GetString("vkey"),
		Id:        int(file.GetDb().JsonDb.GetClientId()),
		Status:    true,
		Remark:    s.GetString("remark"),
		Cnf: &file.Config{
			U:        s.GetString("u"),
			P:        s.GetString("p"),
			Compress: common.GetBoolByStr(s.GetString("compress")),
			Crypt:    s.getBoolNoErr("crypt"),
		},
		ConfigConnAllow: s.getBoolNoErr("config_conn_allow"),
		RateLimit:       file.ClampRateLimit(s.getIntNoErr("rate_limit")),
		MaxConn:         nonNegative(s.getIntNoErr("max_conn")),
		WebUserName:     webUserName,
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
			return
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
	allowChangeUser, err := beego.AppConfig.Bool("allow_user_change_username")
	canChangeUser := s.isAdmin() || (err == nil && allowChangeUser)
	var webUserName string
	if canChangeUser {
		var errMsg string
		webUserName, errMsg = validateWebUsername(s.GetString("web_username"), c.Id)
		if errMsg != "" {
			s.ajaxErr(errMsg)
			return
		}
	}
	newPass := s.GetString("web_password")
	if newPass != "" && len(newPass) < minPasswordLength {
		s.ajaxErr("password must be at least 6 characters")
		return
	}
	if len(newPass) > 72 {
		s.ajaxErr("password length must not exceed 72 bytes")
		return
	}
	var hashedPass string
	if newPass != "" {
		var hashErr error
		hashedPass, hashErr = crypt.HashPassword(newPass)
		if hashErr != nil {
			s.ajaxErr("failed to hash password")
			return
		}
	}
	var newVkey string
	if s.isAdmin() {
		newVkey = s.GetString("vkey")
		if newVkey != "" && !file.GetDb().VerifyVkey(newVkey, c.Id) {
			s.ajaxErr("Vkey duplicate, please reset")
			return
		}
	}

	var oldRate *rate.Rate
	c.Lock()
	oldRateLimit := c.RateLimit
	if s.isAdmin() {
		if newVkey != "" {
			c.VerifyKey = newVkey
		}
		if c.Flow == nil {
			c.Flow = &file.Flow{}
		}
		c.Flow.SetLimit(int64(nonNegative(s.getIntNoErr("flow_limit"))))
		c.RateLimit = file.ClampRateLimit(s.getIntNoErr("rate_limit"))
		c.MaxConn = nonNegative(s.getIntNoErr("max_conn"))
		c.MaxTunnelNum = nonNegative(s.getIntNoErr("max_tunnel"))
		c.ConfigConnAllow = s.getBoolNoErr("config_conn_allow")
	}
	c.Remark = s.GetString("remark")
	if c.Cnf == nil {
		c.Cnf = &file.Config{}
	}
	c.Cnf.U = s.GetString("u")
	c.Cnf.P = s.GetString("p")
	c.Cnf.Compress = common.GetBoolByStr(s.GetString("compress"))
	c.Cnf.Crypt = s.getBoolNoErr("crypt")
	if canChangeUser {
		c.WebUserName = webUserName
	}
	if hashedPass != "" {
		c.WebPassword = hashedPass
		c.BumpSessionEpoch()
	}
	if c.Rate == nil || c.RateLimit != oldRateLimit {
		oldRate = c.Rate
		var newRate *rate.Rate
		if c.RateLimit > 0 {
			newRate = rate.NewRate(int64(c.RateLimit) * 1024)
		} else {
			newRate = rate.NewRate(int64(2 << 23))
		}
		newRate.Start()
		c.Rate = newRate
	}
	c.Unlock()
	if oldRate != nil {
		oldRate.Stop()
	}
	file.GetDb().JsonDb.StoreClientsToJsonFile()
	s.ajaxOk("save success")
}

func (s *ClientController) ChangeStatus() {
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		s.ajaxErr("method not allowed")
		return
	}
	if !s.isAdmin() {
		s.abortForbidden("forbidden")
		return
	}
	id := s.getIntNoErr("id")
	if client, err := file.GetDb().GetClient(id); err == nil {
		newStatus := s.getBoolNoErr("status")
		client.Lock()
		client.Status = newStatus
		client.Unlock()
		if !newStatus {
			client.BumpSessionEpoch()
			server.DelClientConnect(client.Id)
		}
		file.GetDb().JsonDb.StoreClientsToJsonFile()
		s.ajaxOk("modified success")
		return
	}
	s.ajaxErr("modified fail")
}

func (s *ClientController) Del() {
	if s.Ctx.Request.Method != http.MethodPost {
		s.Ctx.Output.SetStatus(http.StatusMethodNotAllowed)
		s.ajaxErr("method not allowed")
		return
	}
	if !s.isAdmin() {
		s.abortForbidden("forbidden")
		return
	}
	id := s.getIntNoErr("id")
	if cl, err := file.GetDb().GetClient(id); err == nil && cl != nil {
		cl.BumpSessionEpoch()
	}
	if err := file.GetDb().DelClient(id); err != nil {
		s.ajaxErr("delete error")
		return
	}
	server.DelTunnelAndHostByClientId(id, false)
	server.DelClientConnect(id)
	s.ajaxOk("delete success")
}
