package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/bridge"
	"github.com/Ning0v0/NPS_Rebuild/lib/cache"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/beego/beego/v2/core/logs"
)

const (
	maxCacheBodyBytes = 2 << 20 // 2 MB per cached HTTP response
	defaultCacheTTL   = 60 * time.Second
)

type cachedHTTPResponse struct {
	statusCode int
	header     http.Header
	body       []byte
}

type httpServer struct {
	BaseServer
	ReadyState
	httpPort      int
	httpsPort     int
	httpServer    *http.Server
	httpListener  net.Listener
	httpsServer   *HttpsServer
	httpsListener net.Listener
	useCache      bool
	addOrigin     bool
	cache         *cache.Cache
	cacheLen      int
	mu            sync.Mutex
	closed        bool
}

func NewHttp(bridge *bridge.Bridge, c *file.Tunnel, httpPort, httpsPort int, useCache bool, cacheLen int, addOrigin bool) *httpServer {
	s := &httpServer{
		BaseServer: BaseServer{
			Task:   c,
			Bridge: bridge,
			Mutex:  sync.Mutex{},
		},
		httpPort:  httpPort,
		httpsPort: httpsPort,
		useCache:  useCache,
		cacheLen:  cacheLen,
		addOrigin: addOrigin,
	}
	if useCache {
		s.cache = cache.New(cacheLen)
	}
	return s
}

func (s *httpServer) Start() (retErr error) {
	defer func() {
		s.SignalReady(retErr)
	}()
	var err error
	if s.ErrorContent, err = common.ReadAllFromFile(filepath.Join(common.GetRunPath(), "web", "static", "page", "error.html")); err != nil {
		s.ErrorContent = []byte("nps 404")
	}
	var httpL, httpsL net.Listener
	if s.httpPort > 0 {
		httpL, err = connection.GetHttpListener()
		if err != nil {
			logs.Error("start http listener error:", err)
			return err
		}
	}
	if s.httpsPort > 0 {
		httpsL, err = connection.GetHttpsListener()
		if err != nil {
			if httpL != nil {
				_ = httpL.Close()
			}
			logs.Error("start https listener error:", err)
			return err
		}
	}
	var httpSrv *http.Server
	var hs *HttpsServer
	if httpL != nil {
		httpSrv = s.NewServer(s.httpPort, "http")
	}
	if httpsL != nil {
		hs = NewHttpsServer(httpsL, s.Bridge, s.useCache, s.cacheLen)
		hs.addOrigin = s.addOrigin
		hs.ErrorContent = s.ErrorContent
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if httpL != nil {
			_ = httpL.Close()
		}
		if httpsL != nil {
			_ = httpsL.Close()
		}
		return nil
	}
	s.httpServer = httpSrv
	s.httpListener = httpL
	s.httpsListener = httpsL
	s.httpsServer = hs
	s.mu.Unlock()
	s.SignalReady(nil)

	if httpSrv != nil && httpL != nil {
		go func() {
			if err = httpSrv.Serve(httpL); err != nil && err != http.ErrServerClosed {
				logs.Error("http proxy server stopped:", err)
			}
		}()
	}
	if hs != nil {
		go func() {
			if err := hs.Start(); err != nil && err != http.ErrServerClosed {
				logs.Error("https proxy server stopped:", err)
			}
		}()
	}
	return nil
}

func (s *httpServer) Close() error {
	s.SignalReady(net.ErrClosed)
	s.mu.Lock()
	s.closed = true
	httpSrv := s.httpServer
	httpL := s.httpListener
	httpsSrv := s.httpsServer
	httpsL := s.httpsListener
	s.mu.Unlock()

	if httpsSrv != nil {
		_ = httpsSrv.Close()
	}
	if httpsL != nil {
		_ = httpsL.Close()
	}
	if httpSrv != nil {
		_ = httpSrv.Close()
	}
	if httpL != nil {
		_ = httpL.Close()
	}
	return nil
}

func (s *httpServer) writeErrorPage(w http.ResponseWriter, statusCode int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(statusCode)
	if len(s.ErrorContent) > 0 {
		_, _ = w.Write(s.ErrorContent)
	} else {
		_, _ = w.Write([]byte("nps 404"))
	}
}

func canUseCache(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Upgrade") != "" || r.Header.Get("Range") != "" {
		return false
	}
	cc := strings.ToLower(r.Header.Get("Cache-Control"))
	if strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") || strings.Contains(cc, "max-age=0") {
		return false
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Pragma")), "no-cache") {
		return false
	}
	return true
}

func acceptEncodingCacheKey(r *http.Request) string {
	ae := strings.ToLower(r.Header.Get("Accept-Encoding"))
	if ae == "" {
		return ""
	}
	var encs []string
	for _, tok := range []string{"br", "deflate", "gzip", "zstd"} {
		if strings.Contains(ae, tok) {
			encs = append(encs, tok)
		}
	}
	return strings.Join(encs, ",")
}

func isCacheableResponse(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	if resp.Header.Get("Set-Cookie") != "" {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") || strings.Contains(ct, "multipart/x-mixed-replace") {
		return false
	}
	cc := strings.ToLower(resp.Header.Get("Cache-Control"))
	for _, directive := range strings.Split(cc, ",") {
		d := strings.TrimSpace(directive)
		switch d {
		case "no-store", "private", "no-cache", "must-revalidate", "proxy-revalidate", "max-age=0", "s-maxage=0":
			return false
		}
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Pragma")), "no-cache") {
		return false
	}
	if exp := strings.TrimSpace(resp.Header.Get("Expires")); exp != "" {
		if exp == "0" || exp == "-1" {
			return false
		}
		if expTime, err := http.ParseTime(exp); err != nil || !expTime.After(time.Now()) {
			return false
		}
	}
	for _, varyVal := range resp.Header.Values("Vary") {
		for _, field := range strings.Split(varyVal, ",") {
			f := strings.ToLower(strings.TrimSpace(field))
			if f != "" && f != "accept-encoding" {
				return false
			}
		}
	}
	if resp.ContentLength > maxCacheBodyBytes {
		return false
	}
	return true
}

func cloneCacheableHeaders(src http.Header) http.Header {
	dst := src.Clone()
	for _, connVal := range dst.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := strings.TrimSpace(field); f != "" {
				dst.Del(f)
			}
		}
	}
	for _, h := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Transfer-Encoding", "Te", "Trailer", "Upgrade"} {
		dst.Del(h)
	}
	return dst
}

func (s *httpServer) handleProxyRequest(w http.ResponseWriter, r *http.Request, scheme string) {
	r.URL.Scheme = scheme
	if r.RequestURI == "" {
		r.RequestURI = r.URL.RequestURI()
	}

	host, err := file.GetDb().GetInfoByHost(r.Host, r)
	if err != nil {
		logs.Notice("the url %s %s %s can't be parsed!", scheme, r.Host, r.RequestURI)
		s.writeErrorPage(w, http.StatusNotFound)
		return
	}
	host.RLock()
	hostID := host.Id
	hostClient := host.Client
	hostTarget := host.Target
	hostPattern := host.Host
	hostFlow := host.Flow
	hostChange := host.HostChange
	headerChange := host.HeaderChange
	host.RUnlock()

	if hostClient == nil || hostTarget == nil {
		s.writeErrorPage(w, http.StatusBadGateway)
		return
	}
	if err := s.CheckFlowAndConnNum(hostClient); err != nil {
		logs.Warn("client id %d, host id %d, error %s, when %s connection", hostClient.Id, hostID, err.Error(), scheme)
		http.Error(w, "service unavailable", http.StatusTooManyRequests)
		return
	}
	defer hostClient.AddConn()

	hostClient.RLock()
	var clientCnf *file.Config
	if hostClient.Cnf != nil {
		cp := *hostClient.Cnf
		clientCnf = &cp
	}
	clientID := hostClient.Id
	clientRate := hostClient.Rate
	hostClient.RUnlock()

	if clientCnf != nil && clientCnf.U != "" && clientCnf.P != "" {
		if !common.CheckAuth(r, clientCnf.U, clientCnf.P) {
			w.Header().Set("WWW-Authenticate", `Basic realm="easyProxy"`)
			http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
			return
		}
	}

	cacheKey := ""
	if s.useCache && s.cache != nil && canUseCache(r) {
		// Use the actual lowercased request host (not host.Host) and Accept-Encoding
		// so wildcard rules and compressed/uncompressed encodings never collide.
		reqHost := strings.ToLower(strings.TrimSpace(r.Host))
		if reqHost == "" {
			reqHost = strings.ToLower(hostPattern)
		}
		cacheKey = scheme + "|" + reqHost + "|" + acceptEncodingCacheKey(r) + "|" + r.URL.RequestURI()
		if v, ok := s.cache.Get(cacheKey); ok {
			cached := v.(*cachedHTTPResponse)
			for k, vals := range cached.header {
				for _, val := range vals {
					w.Header().Add(k, val)
				}
			}
			w.WriteHeader(cached.statusCode)
			if r.Method != http.MethodHead {
				n, _ := w.Write(cached.body)
				if hostFlow != nil {
					hostFlow.Add(0, int64(n))
				}
			}
			return
		}
	}

	targetAddr, err := hostTarget.GetRandomTarget()
	if err != nil {
		logs.Warn(err.Error())
		s.writeErrorPage(w, http.StatusBadGateway)
		return
	}

	isCrypt, isCompress := false, false
	if clientCnf != nil {
		isCrypt = clientCnf.Crypt
		isCompress = clientCnf.Compress
	}
	hostTarget.RLock()
	localProxy := hostTarget.LocalProxy
	hostTarget.RUnlock()

	// Build single-request ReverseProxy whose DialContext tunnels through NPS bridge
	transport := &http.Transport{
		DisableKeepAlives:     true,
		DisableCompression:    true,
		ResponseHeaderTimeout: 60 * time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			lk := conn.NewLink(common.CONN_TCP, targetAddr, isCrypt, isCompress, r.RemoteAddr, localProxy)
			rawTarget, dialErr := s.Bridge.SendLinkInfo(clientID, lk, nil)
			if dialErr != nil {
				logs.Notice("connect to target %s error %s", lk.Host, dialErr)
				return nil, dialErr
			}
			rw := conn.GetConn(rawTarget, lk.Crypt, lk.Compress, clientRate, true)
			return &flowNetConn{
				rw:   rw,
				raw:  rawTarget,
				flow: hostFlow,
			}, nil
		},
	}
	defer transport.CloseIdleConnections()

	targetURL := &url.URL{Scheme: "http", Host: targetAddr}
	rp := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // stream SSE/chunked responses immediately
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.Out.Host = pr.In.Host
			if prior, ok := pr.In.Header["X-Forwarded-For"]; ok {
				pr.Out.Header["X-Forwarded-For"] = append([]string(nil), prior...)
			}
			if s.addOrigin {
				pr.Out.Header.Set("X-Forwarded-Proto", scheme)
				if pr.In.Host != "" {
					pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
				}
			}
			common.ChangeHostAndHeader(pr.Out, hostChange, headerChange, pr.In.RemoteAddr, s.addOrigin)
			if _, ok := pr.Out.Header["User-Agent"]; !ok {
				pr.Out.Header.Set("User-Agent", "")
			}
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, proxyErr error) {
			logs.Notice("http proxy error for %s -> %s: %v", req.Host, targetAddr, proxyErr)
			s.writeErrorPage(rw, http.StatusBadGateway)
		},
	}

	if cacheKey != "" && r.Method == http.MethodGet {
		rp.ModifyResponse = func(resp *http.Response) error {
			if !isCacheableResponse(resp) {
				return nil
			}
			limited := io.LimitReader(resp.Body, maxCacheBodyBytes+1)
			bodyBytes, readErr := io.ReadAll(limited)
			if readErr != nil {
				return readErr
			}
			if int64(len(bodyBytes)) > maxCacheBodyBytes {
				// Too large to cache; stitch bytes back into body stream
				resp.Body = struct {
					io.Reader
					io.Closer
				}{
					Reader: io.MultiReader(bytes.NewReader(bodyBytes), resp.Body),
					Closer: resp.Body,
				}
				return nil
			}
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			s.cache.AddWithTTL(cacheKey, &cachedHTTPResponse{
				statusCode: resp.StatusCode,
				header:     cloneCacheableHeaders(resp.Header),
				body:       bodyBytes,
			}, defaultCacheTTL)
			return nil
		}
	}

	rp.ServeHTTP(w, r)
}

func (s *httpServer) NewServer(port int, scheme string) *http.Server {
	return &http.Server{
		Addr:              ":" + strconv.Itoa(port),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.handleProxyRequest(w, r, scheme)
		}),
		// Disable HTTP/2 on plain/default handler unless explicitly configured
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
	}
}

// flowNetConn wraps an NPS tunnel ReadWriteCloser as a net.Conn and accounts bytes to file.Flow.
type flowNetConn struct {
	rw   io.ReadWriteCloser
	raw  net.Conn
	flow *file.Flow
}

func (c *flowNetConn) Read(p []byte) (int, error) {
	n, err := c.rw.Read(p)
	if n > 0 && c.flow != nil {
		c.flow.Add(0, int64(n))
	}
	return n, err
}

func (c *flowNetConn) Write(p []byte) (int, error) {
	n, err := c.rw.Write(p)
	if n > 0 && c.flow != nil {
		c.flow.Add(int64(n), 0)
	}
	return n, err
}

func (c *flowNetConn) Close() error                       { return c.rw.Close() }
func (c *flowNetConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *flowNetConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *flowNetConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *flowNetConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *flowNetConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
