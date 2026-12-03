package proxy

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/cache"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
)

type cachedCert struct {
	cert    *tls.Certificate
	certMod time.Time
	keyMod  time.Time
}

type HttpsServer struct {
	httpServer
	listener  net.Listener
	tlsSrvMu  sync.Mutex
	tlsSrv    *http.Server
	closed    bool
	certCache sync.Map // map[string]cachedCert
}

func NewHttpsServer(l net.Listener, bridge NetBridge, useCache bool, cacheLen int) *HttpsServer {
	https := &HttpsServer{listener: l}
	https.Bridge = bridge
	https.useCache = useCache
	https.cacheLen = cacheLen
	if useCache {
		https.cache = cache.New(cacheLen)
	}
	return https
}

func (https *HttpsServer) loadCertCached(certFile, keyFile string) (*tls.Certificate, error) {
	certFile = common.ResolveConfigPath(certFile)
	keyFile = common.ResolveConfigPath(keyFile)
	if certFile == "" || keyFile == "" || !common.FileExists(certFile) || !common.FileExists(keyFile) {
		return nil, errors.New("certificate or key file not found")
	}
	certInfo, err := os.Stat(certFile)
	if err != nil {
		return nil, err
	}
	keyInfo, err := os.Stat(keyFile)
	if err != nil {
		return nil, err
	}
	cacheKey := certFile + "|" + keyFile
	if v, ok := https.certCache.Load(cacheKey); ok {
		cc := v.(cachedCert)
		if cc.certMod.Equal(certInfo.ModTime()) && cc.keyMod.Equal(keyInfo.ModTime()) {
			return cc.cert, nil
		}
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	https.certCache.Store(cacheKey, cachedCert{cert: &pair, certMod: certInfo.ModTime(), keyMod: keyInfo.ModTime()})
	return &pair, nil
}

func (https *HttpsServer) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	serverName := ""
	if hello != nil {
		serverName = hello.ServerName
	}
	if serverName != "" {
		r := buildHttpsRequest(serverName)
		if host, err := file.GetDb().GetInfoByHost(serverName, r); err == nil {
			host.RLock()
			certPath := host.CertFilePath
			keyPath := host.KeyFilePath
			host.RUnlock()
			if cert, err := https.loadCertCached(certPath, keyPath); err == nil {
				return cert, nil
			}
		}
	}
	defaultCert := beego.AppConfig.DefaultString("https_default_cert_file", "")
	defaultKey := beego.AppConfig.DefaultString("https_default_key_file", "")
	return https.loadCertCached(defaultCert, defaultKey)
}

// Start runs either SNI passthrough mode (https_just_proxy=true) or TLS-terminating reverse proxy mode.
func (https *HttpsServer) Start() error {
	if b, err := beego.AppConfig.Bool("https_just_proxy"); err == nil && b {
		https.tlsSrvMu.Lock()
		closed := https.closed
		https.tlsSrvMu.Unlock()
		if closed {
			return nil
		}
		conn.Accept(https.listener, func(c net.Conn) {
			https.handleHttps(c)
		})
		return nil
	}

	tlsConf := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: https.getCertificate,
	}
	tlsSrv := https.NewServer(0, "https")
	tlsSrv.TLSConfig = tlsConf
	https.tlsSrvMu.Lock()
	if https.closed {
		https.tlsSrvMu.Unlock()
		return nil
	}
	https.tlsSrv = tlsSrv
	https.tlsSrvMu.Unlock()

	return tlsSrv.Serve(tls.NewListener(https.listener, tlsConf))
}

// Close shuts down the HTTPS listener and TLS server cleanly.
func (https *HttpsServer) Close() error {
	https.tlsSrvMu.Lock()
	https.closed = true
	srv := https.tlsSrv
	https.tlsSrvMu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if https.listener != nil {
		return https.listener.Close()
	}
	return nil
}

// handleHttps handles raw SNI passthrough connections (https_just_proxy=true).
func (https *HttpsServer) handleHttps(c net.Conn) {
	hostName, rb := GetServerNameFromClientHello(c)
	if hostName == "" || len(rb) == 0 {
		_ = c.Close()
		return
	}
	r := buildHttpsRequest(hostName)
	host, err := file.GetDb().GetInfoByHost(hostName, r)
	if err != nil {
		_ = c.Close()
		logs.Notice("the url %s can't be parsed!", hostName)
		return
	}
	host.RLock()
	hID := host.Id
	hClient := host.Client
	hTarget := host.Target
	hFlow := host.Flow
	host.RUnlock()
	if hClient == nil || hTarget == nil {
		_ = c.Close()
		return
	}
	if err := https.CheckFlowAndConnNum(hClient); err != nil {
		logs.Warn("client id %d, host id %d, error %s, when https connection", hClient.Id, hID, err.Error())
		_ = c.Close()
		return
	}
	defer hClient.AddConn()
	targetAddr, err := hTarget.GetRandomTarget()
	if err != nil {
		logs.Warn(err.Error())
		_ = c.Close()
		return
	}
	hTarget.RLock()
	localProxy := hTarget.LocalProxy
	hTarget.RUnlock()
	logs.Trace("new https connection,clientId %d,host %s,remote address %s", hClient.Id, r.Host, c.RemoteAddr().String())
	_ = https.DealClient(conn.NewConn(c), hClient, targetAddr, rb, common.CONN_TCP, nil, hFlow, localProxy)
}

// GetServerNameFromClientHello safely reads a complete TLS ClientHello (including
// multi-record fragments) with a bounded read deadline.
func GetServerNameFromClientHello(c net.Conn) (string, []byte) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer c.SetReadDeadline(time.Time{})

	sni, raw, ok := crypt.ReadClientHelloSNI(c)
	if !ok {
		return "", raw
	}
	return sni, raw
}

func buildHttpsRequest(hostName string) *http.Request {
	r := new(http.Request)
	r.RequestURI = "/"
	r.URL = &url.URL{Scheme: "https", Path: "/"}
	r.Host = hostName
	return r
}
