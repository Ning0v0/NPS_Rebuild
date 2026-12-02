package proxy

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/bridge"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/server/web/session"
)

type TunnelModeServer struct {
	BaseServer
	process  process
	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

// tcp|http|host
func NewTunnelModeServer(process process, bridge NetBridge, task *file.Tunnel) *TunnelModeServer {
	s := new(TunnelModeServer)
	s.bridge = bridge
	s.process = process
	s.task = task
	return s
}

// 开始
func (s *TunnelModeServer) Start() error {
	l, err := net.Listen("tcp", net.JoinHostPort(s.task.ServerIp, strconv.Itoa(s.task.Port)))
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = l.Close()
		return nil
	}
	s.listener = l
	s.mu.Unlock()
	conn.Accept(l, func(c net.Conn) {
		if err := s.CheckFlowAndConnNum(s.task.Client); err != nil {
			logs.Warn("client id %d, task id %d,error %s, when tcp connection", s.task.Client.Id, s.task.Id, err.Error())
			_ = c.Close()
			return
		}
		logs.Trace("new tcp connection,local port %d,client %d,remote address %s", s.task.Port, s.task.Client.Id, c.RemoteAddr())
		_ = s.process(conn.NewConn(c), s)
		s.task.Client.AddConn()
	})
	return nil
}

// close
func (s *TunnelModeServer) Close() error {
	s.mu.Lock()
	s.closed = true
	l := s.listener
	s.mu.Unlock()
	if l != nil {
		return l.Close()
	}
	return nil
}

// web管理方式
type WebServer struct {
	BaseServer
	mu       sync.Mutex
	httpSrv  *http.Server
	stopCh   chan struct{}
	stopOnce sync.Once
}

// 开始
func (s *WebServer) Start() error {
	p, _ := beego.AppConfig.Int("web_port")
	if p == 0 {
		s.mu.Lock()
		ch := s.stopCh
		s.mu.Unlock()
		if ch != nil {
			<-ch
		}
		return nil
	}
	beego.BConfig.CopyRequestBody = true
	beego.BConfig.WebConfig.Session.SessionOn = true
	beego.BConfig.WebConfig.Session.SessionName = "nps_session"
	beego.BConfig.WebConfig.Session.SessionDisableHTTPOnly = false
	beego.BConfig.WebConfig.Session.SessionEnableSidInURLQuery = false
	beego.BConfig.WebConfig.Session.SessionEnableSidInHTTPHeader = false
	beego.BConfig.WebConfig.Session.SessionCookieSameSite = http.SameSiteLaxMode
	beego.SetStaticPath(beego.AppConfig.DefaultString("web_base_url", "")+"/static", filepath.Join(common.GetRunPath(), "web", "static"))
	viewsPath := filepath.Join(common.GetRunPath(), "web", "views")
	beego.SetViewsPath(viewsPath)
	if err := beego.AddViewPath(viewsPath); err != nil {
		logs.Warn("add view path error: %v", err)
	}
	err := errors.New("Web management startup failure ")
	var l net.Listener
	if l, err = connection.GetWebManagerListener(); err == nil {
		openSSL := beego.AppConfig.DefaultString("web_open_ssl", "") == "true"
		sessConf := &session.ManagerConfig{
			CookieName:              beego.BConfig.WebConfig.Session.SessionName,
			EnableSetCookie:         beego.BConfig.WebConfig.Session.SessionAutoSetCookie,
			Gclifetime:              beego.BConfig.WebConfig.Session.SessionGCMaxLifetime,
			Secure:                  openSSL,
			CookieLifeTime:          beego.BConfig.WebConfig.Session.SessionCookieLifeTime,
			ProviderConfig:          filepath.ToSlash(beego.BConfig.WebConfig.Session.SessionProviderConfig),
			DisableHTTPOnly:         beego.BConfig.WebConfig.Session.SessionDisableHTTPOnly,
			Domain:                  beego.BConfig.WebConfig.Session.SessionDomain,
			EnableSidInHTTPHeader:   beego.BConfig.WebConfig.Session.SessionEnableSidInHTTPHeader,
			SessionNameInHTTPHeader: beego.BConfig.WebConfig.Session.SessionNameInHTTPHeader,
			EnableSidInURLQuery:     beego.BConfig.WebConfig.Session.SessionEnableSidInURLQuery,
			CookieSameSite:          beego.BConfig.WebConfig.Session.SessionCookieSameSite,
			SessionIDPrefix:         beego.BConfig.WebConfig.Session.SessionIDPrefix,
		}
		if beego.GlobalSessions, err = session.NewManager(beego.BConfig.WebConfig.Session.SessionProvider, sessConf); err != nil {
			_ = l.Close()
			return err
		}
		go beego.GlobalSessions.GC()
		beego.BeeApp.Handlers.Init()
		srv := &http.Server{
			Handler:           beego.BeeApp.Handlers,
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		}
		s.mu.Lock()
		s.httpSrv = srv
		s.mu.Unlock()
		if openSSL {
			keyPath := common.ResolveConfigPath(beego.AppConfig.DefaultString("web_key_file", ""))
			certPath := common.ResolveConfigPath(beego.AppConfig.DefaultString("web_cert_file", ""))
			err = srv.ServeTLS(l, certPath, keyPath)
		} else {
			err = srv.Serve(l)
		}
	} else {
		logs.Error(err)
	}
	return err
}

func (s *WebServer) Close() error {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		if s.stopCh != nil {
			close(s.stopCh)
		}
		s.mu.Unlock()
	})
	s.mu.Lock()
	srv := s.httpSrv
	s.mu.Unlock()
	if srv != nil {
		return srv.Close()
	}
	return nil
}

// new
func NewWebServer(bridge *bridge.Bridge) *WebServer {
	s := &WebServer{
		stopCh: make(chan struct{}),
	}
	s.bridge = bridge
	return s
}

type process func(c *conn.Conn, s *TunnelModeServer) error

// tcp proxy
func ProcessTunnel(c *conn.Conn, s *TunnelModeServer) error {
	if s.task == nil || s.task.Target == nil || s.task.Client == nil {
		_ = c.Close()
		return errors.New("tunnel task target or client not configured")
	}
	targetAddr, err := s.task.Target.GetRandomTarget()
	if err != nil {
		c.Close()
		logs.Warn("tcp port %d ,client id %d,task id %d connect error %s", s.task.Port, s.task.Client.Id, s.task.Id, err.Error())
		return err
	}
	return s.DealClient(c, s.task.Client, targetAddr, nil, common.CONN_TCP, nil, s.task.Flow, s.task.Target.LocalProxy)
}

// http proxy
func ProcessHttp(c *conn.Conn, s *TunnelModeServer) error {
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, addr, rb, err, r := c.GetHost()
	if err != nil {
		_ = c.Close()
		logs.Info(err)
		return err
	}
	_ = c.SetReadDeadline(time.Time{})
	var authUser, authPass string
	if s.task.Client != nil && s.task.Client.Cnf != nil {
		authUser = s.task.Client.Cnf.U
		authPass = s.task.Client.Cnf.P
	}
	if err := s.auth(r, c, authUser, authPass); err != nil {
		return err
	}
	var onConnected func()
	if r.Method == http.MethodConnect {
		rb = nil
		onConnected = func() {
			_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		}
	}
	localProxy := s.task.Target != nil && s.task.Target.LocalProxy
	return s.DealClient(c, s.task.Client, addr, rb, common.CONN_TCP, onConnected, s.task.Flow, localProxy)
}
