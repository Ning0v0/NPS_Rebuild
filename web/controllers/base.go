package controllers

import (
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server"
	beego "github.com/beego/beego/v2/server/web"
)

type BaseController struct {
	beego.Controller
	controllerName  string
	actionName      string
	apiAuthed       bool
	isAdminUser     bool
	currentClientID int
	hasClientID     bool
}

func isValidAPIAuth(md5Key string, timestamp int, configKey string, now int64) bool {
	if configKey == "" || md5Key == "" {
		return false
	}
	diff := now - int64(timestamp)
	if diff < -20 || diff > 20 {
		return false
	}
	expected := crypt.Md5(configKey + strconv.Itoa(timestamp))
	return crypt.ConstantTimeEqual(strings.ToLower(md5Key), expected)
}

func (s *BaseController) IsAdmin() bool {
	return s.isAdminUser
}

func (s *BaseController) CurrentClientID() (int, bool) {
	return s.currentClientID, s.hasClientID
}

func (s *BaseController) abortUnauthorized() {
	if s.IsAjax() || s.Ctx.Request.Method != http.MethodGet {
		s.Ctx.Output.SetStatus(http.StatusUnauthorized)
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "unauthorized"}
		s.ServeJSON()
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
		s.ServeJSON()
	} else {
		s.error()
	}
	s.StopRun()
}

// Prepare validates authentication, CSRF tokens, and multi-user authorization.
func (s *BaseController) Prepare() {
	s.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
	controllerName, actionName := s.GetControllerAndAction()
	if strings.HasSuffix(controllerName, "Controller") {
		s.controllerName = strings.ToLower(controllerName[0 : len(controllerName)-len("Controller")])
	} else {
		s.controllerName = strings.ToLower(controllerName)
	}
	s.actionName = strings.ToLower(actionName)

	// Web API verification:
	// param 1 is md5(auth_key + timestamp)
	// param 2 is timestamp (within +-20s window)
	// Requires auth_key to be non-empty in configuration.
	md5Key := s.GetString("auth_key")
	timestamp := s.GetIntNoErr("timestamp")
	configKey := beego.AppConfig.DefaultString("auth_key", "")
	if isValidAPIAuth(md5Key, timestamp, configKey, time.Now().Unix()) {
		s.apiAuthed = true
		s.isAdminUser = true
		s.Data["isAdmin"] = true
	} else {
		if s.GetSession("auth") != true {
			s.abortUnauthorized()
			return
		}
		isAdmin, ok := s.GetSession("isAdmin").(bool)
		if !ok {
			s.DestroySession()
			s.abortUnauthorized()
			return
		}
		s.isAdminUser = isAdmin

		csrf, ok := s.GetSession("csrf_token").(string)
		if !ok || csrf == "" {
			csrf = crypt.GetRandomString(32)
			s.SetSession("csrf_token", csrf)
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
				s.DestroySession()
				s.abortUnauthorized()
				return
			}
			s.currentClientID = clientID
			s.hasClientID = true
			s.Data["isAdmin"] = false
			s.Data["username"] = s.GetSession("username")
			s.CheckUserAuth()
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

// 加载模板
func (s *BaseController) display(tpl ...string) {
	s.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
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

// 错误
func (s *BaseController) error() {
	s.Data["web_base_url"] = beego.AppConfig.DefaultString("web_base_url", "")
	s.Layout = "public/layout.html"
	s.TplName = "public/error.html"
}

// getEscapeString
func (s *BaseController) getEscapeString(key string) string {
	return html.EscapeString(s.GetString(key))
}

// 去掉没有err返回值的int
func (s *BaseController) GetIntNoErr(key string, def ...int) int {
	strv := s.Ctx.Input.Query(key)
	if len(strv) == 0 && len(def) > 0 {
		return def[0]
	}
	val, _ := strconv.Atoi(strv)
	return val
}

// 获取去掉错误的bool值
func (s *BaseController) GetBoolNoErr(key string, def ...bool) bool {
	strv := s.Ctx.Input.Query(key)
	if len(strv) == 0 && len(def) > 0 {
		return def[0]
	}
	val, _ := strconv.ParseBool(strv)
	return val
}

// ajax正确返回
func (s *BaseController) AjaxOk(str string) {
	s.Data["json"] = ajax(str, 1)
	s.ServeJSON()
	s.StopRun()
}

// ajax错误返回
func (s *BaseController) AjaxErr(str string) {
	s.Data["json"] = ajax(str, 0)
	s.ServeJSON()
	s.StopRun()
}

// 组装ajax
func ajax(str string, status int) map[string]interface{} {
	json := make(map[string]interface{})
	json["status"] = status
	json["msg"] = str
	return json
}

// ajax table返回
func (s *BaseController) AjaxTable(list interface{}, cnt int, recordsTotal int, kwargs map[string]interface{}) {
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
	s.ServeJSON()
	s.StopRun()
}

// ajax table参数
func (s *BaseController) GetAjaxParams() (start, limit int) {
	return s.GetIntNoErr("offset"), s.GetIntNoErr("limit")
}

func (s *BaseController) SetInfo(name string) {
	s.Data["name"] = name
}

func (s *BaseController) SetType(name string) {
	s.Data["type"] = name
}

func (s *BaseController) CheckUserAuth() {
	clientID, ok := s.CurrentClientID()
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
			if id := s.GetIntNoErr("id"); id != clientID {
				s.abortForbidden("forbidden")
				return
			}
		default:
			s.abortForbidden("forbidden")
			return
		}
	case "index":
		switch s.actionName {
		case "index", "help", "tcp", "udp", "socks5", "http", "file", "secret", "p2p", "host":
			return
		case "all", "gettunnel", "hostlist", "add", "addhost":
			if reqCID := s.GetIntNoErr("client_id"); reqCID != 0 && reqCID != clientID {
				s.abortForbidden("forbidden")
				return
			}
		case "getonetunnel", "edit", "stop", "del", "start":
			id := s.GetIntNoErr("id")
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
				if reqCID := s.GetIntNoErr("client_id"); reqCID != 0 && reqCID != clientID {
					s.abortForbidden("forbidden")
					return
				}
			}
		case "gethost", "delhost", "edithost":
			id := s.GetIntNoErr("id")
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
				if reqCID := s.GetIntNoErr("client_id"); reqCID != 0 && reqCID != clientID {
					s.abortForbidden("forbidden")
					return
				}
			}
		default:
			s.abortForbidden("forbidden")
			return
		}
	}
}
