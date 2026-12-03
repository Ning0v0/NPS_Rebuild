package proxy

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/bridge"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	libproxy "github.com/Ning0v0/NPS_Rebuild/lib/proxy"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/server/web/session"
)

type TunnelModeServer = libproxy.TunnelModeServer

var (
	NewTunnelModeServer = libproxy.NewTunnelModeServer
	ProcessTunnel       = libproxy.ProcessTunnel
	ProcessHttp         = libproxy.ProcessHttp
)

// WebServer serves the NPS management UI and API, enforcing HTTPS transport.
type WebServer struct {
	BaseServer
	mu       sync.Mutex
	httpSrv  *http.Server
	stopCh   chan struct{}
	stopOnce sync.Once
}

// Start starts the Web management server with mandatory HTTPS (or trusted reverse-proxy HTTPS mode).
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
		openSSLSetting := strings.ToLower(strings.TrimSpace(beego.AppConfig.DefaultString("web_open_ssl", "")))
		trustedProxies := strings.TrimSpace(beego.AppConfig.DefaultString("trusted_proxies", ""))
		reverseProxyMode := openSSLSetting == "false" && trustedProxies != ""
		if openSSLSetting == "false" && !reverseProxyMode {
			logs.Warn("web_open_ssl=false without trusted_proxies is disallowed; enforcing HTTPS on web management port")
		}

		// Session cookies must always have the Secure attribute because HTTPS is mandatory
		// (either directly via TLS or terminated at a trusted HTTPS reverse proxy).
		sessConf := &session.ManagerConfig{
			CookieName:              beego.BConfig.WebConfig.Session.SessionName,
			EnableSetCookie:         beego.BConfig.WebConfig.Session.SessionAutoSetCookie,
			Gclifetime:              beego.BConfig.WebConfig.Session.SessionGCMaxLifetime,
			Secure:                  true,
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
		if !reverseProxyMode {
			rawCert := strings.TrimSpace(beego.AppConfig.DefaultString("web_cert_file", ""))
			if rawCert == "" {
				rawCert = "conf/web.pem"
			}
			rawKey := strings.TrimSpace(beego.AppConfig.DefaultString("web_key_file", ""))
			if rawKey == "" {
				rawKey = "conf/web.key"
			}
			certPath := resolveWebCertTarget(rawCert)
			keyPath := resolveWebCertTarget(rawKey)
			hosts := []string{
				beego.AppConfig.DefaultString("web_host", ""),
				beego.AppConfig.DefaultString("web_ip", ""),
			}
			cert, generated, certErr := crypt.EnsureWebTLSCert(certPath, keyPath, hosts)
			if certErr != nil {
				_ = l.Close()
				return certErr
			}
			if generated {
				logs.Info("generated self-signed HTTPS certificate for Web management at %s", certPath)
			}
			tlsCfg := &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			}
			wrapped := newHttpOrTLSListener(l, tlsCfg)
			err = srv.Serve(wrapped)
		} else {
			logs.Info("Web management running behind trusted HTTPS reverse proxies (%s)", trustedProxies)
			err = srv.Serve(l)
		}
	} else {
		logs.Error(err)
	}
	return err
}

func resolveWebCertTarget(p string) string {
	resolved := common.ResolveConfigPath(p)
	if resolved != "" && !filepath.IsAbs(resolved) && !common.FileExists(resolved) {
		return filepath.Join(common.GetRunPath(), resolved)
	}
	return resolved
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

func NewWebServer(bridge *bridge.Bridge) *WebServer {
	s := &WebServer{
		stopCh: make(chan struct{}),
	}
	s.Bridge = bridge
	return s
}

type peekedConn struct {
	net.Conn
	first    byte
	hasFirst bool
}

func (c *peekedConn) Read(p []byte) (int, error) {
	if c.hasFirst && len(p) > 0 {
		p[0] = c.first
		c.hasFirst = false
		if len(p) == 1 {
			return 1, nil
		}
		n, err := c.Conn.Read(p[1:])
		return 1 + n, err
	}
	return c.Conn.Read(p)
}

const (
	maxGlobalPeekConns = 2048
	maxPerIPPeekConns  = 32
	peekFirstByteTTL   = 2 * time.Second
)

// httpOrTLSListener peeks the first byte of each connection so TLS clients receive
// a *tls.Conn (r.TLS != nil) while plain HTTP requests arrive with r.TLS == nil and
// are immediately redirected/rejected by router middleware without serving app content.
type httpOrTLSListener struct {
	net.Listener
	tlsCfg    *tls.Config
	readyCh   chan net.Conn
	errCh     chan error
	sem       chan struct{}
	ipMu      sync.Mutex
	ipConns   map[string]int
	stopCh    chan struct{}
	closeOnce sync.Once
}

func newHttpOrTLSListener(inner net.Listener, tlsCfg *tls.Config) *httpOrTLSListener {
	l := &httpOrTLSListener{
		Listener: inner,
		tlsCfg:   tlsCfg,
		readyCh:  make(chan net.Conn, 128),
		errCh:    make(chan error, 1),
		sem:      make(chan struct{}, maxGlobalPeekConns),
		ipConns:  make(map[string]int),
		stopCh:   make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *httpOrTLSListener) acquireIPSlot(ip string) bool {
	l.ipMu.Lock()
	defer l.ipMu.Unlock()
	if l.ipConns[ip] >= maxPerIPPeekConns {
		return false
	}
	l.ipConns[ip]++
	return true
}

func (l *httpOrTLSListener) releaseIPSlot(ip string) {
	l.ipMu.Lock()
	if cur := l.ipConns[ip]; cur <= 1 {
		delete(l.ipConns, ip)
	} else {
		l.ipConns[ip] = cur - 1
	}
	l.ipMu.Unlock()
}

func (l *httpOrTLSListener) acceptLoop() {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.errCh <- err:
			default:
			}
			return
		}
		ip := ""
		if ra := raw.RemoteAddr(); ra != nil {
			ip = common.GetIpByAddr(ra.String())
		}
		if !l.acquireIPSlot(ip) {
			_ = raw.Close()
			continue
		}
		select {
		case l.sem <- struct{}{}:
			go l.classify(raw, ip)
		default:
			l.releaseIPSlot(ip)
			_ = raw.Close()
		}
	}
}

func (l *httpOrTLSListener) classify(raw net.Conn, ip string) {
	defer func() {
		<-l.sem
		l.releaseIPSlot(ip)
	}()
	_ = raw.SetReadDeadline(time.Now().Add(peekFirstByteTTL))
	var first [1]byte
	_, err := io.ReadFull(raw, first[:])
	if err != nil {
		_ = raw.Close()
		return
	}
	_ = raw.SetReadDeadline(time.Time{})

	pc := &peekedConn{Conn: raw, first: first[0], hasFirst: true}
	var out net.Conn = pc
	// 0x16 = TLS record ContentType Handshake (ClientHello)
	if first[0] == 0x16 {
		out = tls.Server(pc, l.tlsCfg)
	}
	select {
	case l.readyCh <- out:
	case <-l.stopCh:
		_ = out.Close()
	}
}

func (l *httpOrTLSListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.readyCh:
		return c, nil
	case err := <-l.errCh:
		return nil, err
	case <-l.stopCh:
		return nil, net.ErrClosed
	}
}

func (l *httpOrTLSListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.stopCh)
		err = l.Listener.Close()
		for {
			select {
			case c := <-l.readyCh:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return err
}
