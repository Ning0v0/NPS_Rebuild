package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
)

type dialBridge struct{}

func (dialBridge) SendLinkInfo(_ int, link *conn.Link, _ *file.Tunnel) (net.Conn, error) {
	return net.Dial("tcp", link.Host)
}

func TestHTTPReverseProxyAuthBodyAndSafeCache(t *testing.T) {
	db := file.InitDbForTest(t.TempDir())

	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		switch r.URL.Path {
		case "/public.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("cached-body"))
		case "/private.json":
			w.Header().Set("Set-Cookie", "sid=secret")
			_, _ = w.Write([]byte("private-body"))
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Hits", string(rune('0'+n)))
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	c := &file.Client{
		Id:        1,
		VerifyKey: "vkey-http-test-01",
		Status:    true,
		Cnf:       &file.Config{U: "alice", P: "secret"},
		Flow:      &file.Flow{},
	}
	if err := db.NewClient(c); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Rate.Stop()

	cPublic := &file.Client{
		Id:        2,
		VerifyKey: "vkey-http-test-02",
		Status:    true,
		Cnf:       &file.Config{},
		Flow:      &file.Flow{},
	}
	if err := db.NewClient(cPublic); err != nil {
		t.Fatalf("NewClient public: %v", err)
	}
	defer cPublic.Rate.Stop()

	_ = db.NewHost(&file.Host{
		Id:     1,
		Host:   "auth.example.test",
		Scheme: "all",
		Client: c,
		Target: &file.Target{TargetStr: backendAddr},
	})
	_ = db.NewHost(&file.Host{
		Id:     2,
		Host:   "pub.example.test",
		Scheme: "all",
		Client: cPublic,
		Target: &file.Target{TargetStr: backendAddr},
	})

	srv := NewHttp(nil, nil, 0, 0, true, 32, true)
	srv.Bridge = dialBridge{}
	srv.ErrorContent = []byte("custom 404")
	handler := srv.NewServer(0, "http").Handler

	// 1. Unknown host -> 404 error page
	rr404 := httptest.NewRecorder()
	req404 := httptest.NewRequest(http.MethodGet, "http://unknown.test/", nil)
	handler.ServeHTTP(rr404, req404)
	if rr404.Code != http.StatusNotFound || !strings.Contains(rr404.Body.String(), "custom 404") {
		t.Fatalf("expected 404 custom error page, got %d %q", rr404.Code, rr404.Body.String())
	}

	// 2. Basic Auth enforced
	rr401 := httptest.NewRecorder()
	req401 := httptest.NewRequest(http.MethodPost, "http://auth.example.test/echo", strings.NewReader("payload"))
	handler.ServeHTTP(rr401, req401)
	if rr401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without creds, got %d", rr401.Code)
	}

	rrAuth := httptest.NewRecorder()
	reqAuth := httptest.NewRequest(http.MethodPost, "http://auth.example.test/echo", strings.NewReader("payload-123"))
	reqAuth.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")))
	handler.ServeHTTP(rrAuth, reqAuth)
	if rrAuth.Code != http.StatusOK || rrAuth.Body.String() != "payload-123" {
		t.Fatalf("expected 200 echoed body, got %d %q", rrAuth.Code, rrAuth.Body.String())
	}

	// 3. Cacheable GET hits backend once; Set-Cookie response is never cached
	hits.Store(0)
	for i := 0; i < 2; i++ {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://pub.example.test/public.txt", nil)
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK || rr.Body.String() != "cached-body" {
			t.Fatalf("public.txt iter %d failed: %d %q", i, rr.Code, rr.Body.String())
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("expected /public.txt to hit backend once (cached), got %d hits", hits.Load())
	}

	hits.Store(0)
	for i := 0; i < 2; i++ {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://pub.example.test/private.json", nil)
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("private.json iter %d failed: %d", i, rr.Code)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("expected Set-Cookie response NOT to be cached (2 hits), got %d", hits.Load())
	}
}

func TestProcessHttpConnectChecksAuthBefore200(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	task := &file.Tunnel{
		Client: &file.Client{Cnf: &file.Config{U: "admin", P: "pass"}},
		Target: &file.Target{},
		Flow:   &file.Flow{},
	}
	srv := NewTunnelModeServer(ProcessHttp, dialBridge{}, task)

	done := make(chan error, 1)
	go func() {
		done <- ProcessHttp(conn.NewConn(c2), srv)
	}()

	_, _ = c1.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(c1), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before CONNECT 200, got %d", resp.StatusCode)
	}
	if err := <-done; err == nil {
		t.Fatal("expected auth error from ProcessHttp")
	}
}

func TestSocks5BindUnsupportedAndReplyIPv6(t *testing.T) {
	v4 := buildSocksReply(succeeded, "127.0.0.1", 1080)
	if len(v4) != 10 || v4[3] != ipV4 {
		t.Fatalf("unexpected IPv4 SOCKS5 reply: %v", v4)
	}
	v6 := buildSocksReply(succeeded, "::1", 1080)
	if len(v6) != 22 || v6[3] != ipV6 {
		t.Fatalf("unexpected IPv6 SOCKS5 reply: %v", v6)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srv := NewSock5ModeServer(dialBridge{}, &file.Tunnel{
		Client: &file.Client{Cnf: &file.Config{}},
		Target: &file.Target{},
		Flow:   &file.Flow{},
	})
	go srv.HandleConn(c2)

	// SOCKS5 greeting (no-auth) + BIND command (2)
	_, _ = c1.Write([]byte{5, 1, 0})
	var greet [2]byte
	if _, err := io.ReadFull(c1, greet[:]); err != nil || greet != [2]byte{5, 0} {
		t.Fatalf("unexpected greeting reply: %v (%v)", greet, err)
	}
	_, _ = c1.Write([]byte{5, bindMethod, 0})
	var rep [10]byte
	if _, err := io.ReadFull(c1, rep[:]); err != nil {
		t.Fatalf("expected reply for BIND, got err %v", err)
	}
	if rep[1] != commandNotSupported {
		t.Fatalf("expected commandNotSupported (%d), got %d", commandNotSupported, rep[1])
	}
}

func TestGetServerNameFromClientHelloFragmented(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Use a real TLS client to emit a modern TLS 1.3 ClientHello with SNI
	go func() {
		tlsCli := tls.Client(c1, &tls.Config{
			ServerName:         "sni.nps-rebuild.test",
			InsecureSkipVerify: true,
		})
		_ = tlsCli.Handshake()
	}()

	sni, raw := GetServerNameFromClientHello(c2)
	if sni != "sni.nps-rebuild.test" {
		t.Fatalf("expected SNI %q, got %q (raw len=%d)", "sni.nps-rebuild.test", sni, len(raw))
	}
}

func TestCloseBeforeStartDoesNotPanic(t *testing.T) {
	if err := NewTunnelModeServer(ProcessTunnel, dialBridge{}, &file.Tunnel{}).Close(); err != nil {
		t.Fatalf("TunnelModeServer.Close: %v", err)
	}
	if err := NewUdpModeServer(nil, &file.Tunnel{}).Close(); err != nil {
		t.Fatalf("UdpModeServer.Close: %v", err)
	}
	if err := NewSock5ModeServer(dialBridge{}, &file.Tunnel{}).Close(); err != nil {
		t.Fatalf("Sock5ModeServer.Close: %v", err)
	}
	ws := NewWebServer(nil)
	if err := ws.Close(); err != nil {
		t.Fatalf("WebServer.Close: %v", err)
	}
}

func TestP2PServerDropsUnknownUnauthenticatedKeys(t *testing.T) {
	file.InitDbForTest(t.TempDir())
	srv := NewP2PServer(0)
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}

	srv.handleP2P(addr, "forgedkey1*#*p2pp")
	srv.handleP2P(addr, "forgedkey2*#*p2pv")

	srv.p2pMu.Lock()
	n := len(srv.p2p)
	srv.p2pMu.Unlock()
	if n != 0 {
		t.Fatalf("expected 0 p2p entries for unauthenticated keys, got %d", n)
	}
}

func TestHTTPCacheCookieBypassWildcardIsolationAndHopByHop(t *testing.T) {
	db := file.InitDbForTest(t.TempDir())
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Keep-Alive", "timeout=5")
		if r.URL.Path == "/vary-cookie" {
			w.Header().Set("Vary", "Cookie")
		}
		_, _ = w.Write([]byte("host=" + r.Host + "|cookie=" + r.Header.Get("Cookie")))
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	c := &file.Client{Id: 10, Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = db.NewHost(&file.Host{
		Id:       10,
		Host:     "*.wild.test",
		Scheme:   "all",
		Location: "/",
		Client:   c,
		Flow:     &file.Flow{},
		Target:   &file.Target{TargetStr: backendAddr},
	})

	hs := NewHttp(nil, nil, 0, 0, true, 16, false)
	hs.Bridge = dialBridge{}

	// 1. Authenticated request with Cookie must NOT be cached or served to anonymous user
	reqCookie := httptest.NewRequest(http.MethodGet, "http://a.wild.test/profile", nil)
	reqCookie.Header.Set("Cookie", "session=admin-secret")
	rrCookie := httptest.NewRecorder()
	hs.handleProxyRequest(rrCookie, reqCookie, "http")
	if !strings.Contains(rrCookie.Body.String(), "session=admin-secret") {
		t.Fatalf("unexpected body for cookie req: %s", rrCookie.Body.String())
	}

	reqAnon := httptest.NewRequest(http.MethodGet, "http://a.wild.test/profile", nil)
	rrAnon := httptest.NewRecorder()
	hs.handleProxyRequest(rrAnon, reqAnon, "http")
	if strings.Contains(rrAnon.Body.String(), "admin-secret") {
		t.Fatalf("CRITICAL: cached Cookie response leaked to anonymous visitor: %s", rrAnon.Body.String())
	}

	// 2. Wildcard subdomains a.wild.test and b.wild.test must NOT collide in cache
	reqA := httptest.NewRequest(http.MethodGet, "http://a.wild.test/page", nil)
	rrA := httptest.NewRecorder()
	hs.handleProxyRequest(rrA, reqA, "http")

	reqB := httptest.NewRequest(http.MethodGet, "http://b.wild.test/page", nil)
	rrB := httptest.NewRecorder()
	hs.handleProxyRequest(rrB, reqB, "http")
	if !strings.Contains(rrB.Body.String(), "host=b.wild.test") {
		t.Fatalf("wildcard cache collision: b.wild.test got %q", rrB.Body.String())
	}

	// 3. Cached replay for a.wild.test/page must strip hop-by-hop headers (and unit-test Connection-nominated stripping)
	reqA2 := httptest.NewRequest(http.MethodGet, "http://a.wild.test/page", nil)
	rrA2 := httptest.NewRecorder()
	hs.handleProxyRequest(rrA2, reqA2, "http")
	if rrA2.Header().Get("Keep-Alive") != "" || rrA2.Header().Get("Connection") != "" {
		t.Fatalf("expected hop-by-hop headers stripped on cached replay, got %v", rrA2.Header())
	}
	cleaned := cloneCacheableHeaders(http.Header{
		"Connection":   {"X-Custom-Hop, keep-alive"},
		"X-Custom-Hop": {"secret-hop"},
		"Content-Type": {"text/plain"},
	})
	if cleaned.Get("X-Custom-Hop") != "" || cleaned.Get("Connection") != "" || cleaned.Get("Content-Type") != "text/plain" {
		t.Fatalf("cloneCacheableHeaders failed: %v", cleaned)
	}

	// 4. Vary: Cookie response must not be cached
	before := hits.Load()
	for i := 0; i < 2; i++ {
		reqV := httptest.NewRequest(http.MethodGet, "http://a.wild.test/vary-cookie", nil)
		hs.handleProxyRequest(httptest.NewRecorder(), reqV, "http")
	}
	if hits.Load()-before != 2 {
		t.Fatalf("expected Vary: Cookie responses to bypass cache, got %d backend hits", hits.Load()-before)
	}
}

func TestSOCKS5EmptyMultiAccountFallsBackToClientCnfAndRejectsUnOfferedMethod(t *testing.T) {
	task := &file.Tunnel{
		Id:           1,
		Mode:         "socks5",
		Client:       &file.Client{Id: 1, Cnf: &file.Config{U: "user1", P: "pass1"}, Flow: &file.Flow{}},
		MultiAccount: &file.MultiAccount{AccountMap: map[string]string{}},
		Flow:         &file.Flow{},
		Target:       &file.Target{},
	}
	srv := NewSock5ModeServer(dialBridge{}, task)

	// 1. Client only offers No-Auth (0x00) when auth is required -> must reply 0x05, 0xFF
	s1, c1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		srv.HandleConn(s1)
		close(done1)
	}()
	_, _ = c1.Write([]byte{5, 1, 0})
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c1, reply); err != nil || reply[0] != 5 || reply[1] != 0xFF {
		t.Fatalf("expected SOCKS5 0x05 0xFF when auth method not offered, got %x (err=%v)", reply, err)
	}
	_ = c1.Close()
	<-done1

	// 2. Empty MultiAccount.AccountMap must fall back to Client.Cnf.U/P
	s2, c2 := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Auth(s2)
		_ = s2.Close()
	}()
	// RFC 1929 auth: ver=1, ulen=5, "user1", plen=5, "pass1"
	_, _ = c2.Write([]byte{1, 5, 'u', 's', 'e', 'r', '1', 5, 'p', 'a', 's', 's', '1'})
	authReply := make([]byte, 2)
	_, _ = io.ReadFull(c2, authReply)
	_ = c2.Close()
	if err := <-errCh; err != nil || authReply[1] != authSuccess {
		t.Fatalf("expected fallback to Client.Cnf credentials to succeed, err=%v reply=%x", err, authReply)
	}
}

type pipeBridge struct {
	serverSide net.Conn
}

func (b *pipeBridge) SendLinkInfo(_ int, _ *conn.Link, _ *file.Tunnel) (net.Conn, error) {
	return b.serverSide, nil
}

func TestUDPModeServerConcurrentWriteNoRaceAndCloseCleansSessions(t *testing.T) {
	sSide, cSide := net.Pipe()
	defer cSide.Close()

	go func() {
		_, _ = io.Copy(io.Discard, cSide)
	}()

	task := &file.Tunnel{
		Id:     5,
		Mode:   "udp",
		Client: &file.Client{Id: 5, Status: true, Cnf: &file.Config{Compress: true}, Flow: &file.Flow{}},
		Flow:   &file.Flow{},
		Target: &file.Target{TargetStr: "127.0.0.1:9999"},
	}
	srv := NewUdpModeServer(&pipeBridge{serverSide: sSide}, task)
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 55555}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			srv.process(addr, []byte("udp-packet"))
		}(i)
	}
	time.Sleep(50 * time.Millisecond)
	_ = srv.Close()
	wg.Wait()
}

func TestDisabledClientBlockedAndReverseProxyRewriteHeaders(t *testing.T) {
	bs := NewBaseServer(nil, nil)
	disabledCli := &file.Client{Id: 9, Status: false, Flow: &file.Flow{}}
	if err := bs.CheckFlowAndConnNum(disabledCli); err == nil {
		t.Fatal("expected CheckFlowAndConnNum to reject disabled client")
	}

	// Verify TunnelModeServer.Close before Start prevents binding a leaked listener
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	tms := NewTunnelModeServer(ProcessTunnel, dialBridge{}, &file.Tunnel{Port: port, ServerIp: "127.0.0.1"})
	_ = tms.Close()
	if err := tms.Start(); err != nil {
		t.Fatalf("Start on pre-closed TunnelModeServer returned error: %v", err)
	}

	// Verify ReverseProxy with addOrigin=true appends RemoteAddr once (not duplicated)
	// and addOrigin=false does not force-inject X-Forwarded-For.
	var gotXFF string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXFF = r.Header.Get("X-Forwarded-For")
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	db := file.InitDbForTest(t.TempDir())
	cli := &file.Client{Id: 12, Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = db.NewHost(&file.Host{
		Id:       12,
		Host:     "xff.test",
		Scheme:   "all",
		Location: "/",
		Client:   cli,
		Flow:     &file.Flow{},
		Target:   &file.Target{TargetStr: backendAddr},
	})

	hsNoOrigin := NewHttp(nil, nil, 0, 0, false, 0, false)
	hsNoOrigin.Bridge = dialBridge{}
	req1 := httptest.NewRequest(http.MethodGet, "http://xff.test/", nil)
	req1.RemoteAddr = "198.51.100.10:4444"
	hsNoOrigin.handleProxyRequest(httptest.NewRecorder(), req1, "http")
	if gotXFF != "" {
		t.Fatalf("expected empty X-Forwarded-For when addOrigin=false, got %q", gotXFF)
	}

	hsOrigin := NewHttp(nil, nil, 0, 0, false, 0, true)
	hsOrigin.Bridge = dialBridge{}
	req2 := httptest.NewRequest(http.MethodGet, "http://xff.test/", nil)
	req2.RemoteAddr = "198.51.100.10:4444"
	hsOrigin.handleProxyRequest(httptest.NewRecorder(), req2, "http")
	if gotXFF != "198.51.100.10" {
		t.Fatalf("expected single X-Forwarded-For IP when addOrigin=true, got %q", gotXFF)
	}
}

func TestHTTPHeadDoesNotPoisonGetCacheAndSSEBypassesCache(t *testing.T) {
	db := file.InitDbForTest(t.TempDir())
	var sseHits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/events" {
			sseHits.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: hello\n\n"))
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write([]byte("full-get-payload"))
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	cli := &file.Client{Id: 20, Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = db.NewHost(&file.Host{
		Id:       20,
		Host:     "cachehead.test",
		Scheme:   "all",
		Location: "/",
		Client:   cli,
		Flow:     &file.Flow{},
		Target:   &file.Target{TargetStr: backendAddr},
	})

	hs := NewHttp(nil, nil, 0, 0, true, 16, false)
	hs.Bridge = dialBridge{}

	// 1. Send HEAD first, then GET -> GET must still receive full body (not poisoned 0 bytes!)
	hs.handleProxyRequest(httptest.NewRecorder(), httptest.NewRequest(http.MethodHead, "http://cachehead.test/file.txt", nil), "http")
	rrGet := httptest.NewRecorder()
	hs.handleProxyRequest(rrGet, httptest.NewRequest(http.MethodGet, "http://cachehead.test/file.txt", nil), "http")
	if rrGet.Body.String() != "full-get-payload" {
		t.Fatalf("CRITICAL: HEAD poisoned GET cache, got body %q", rrGet.Body.String())
	}

	// 2. SSE response must bypass cache completely
	for i := 0; i < 2; i++ {
		hs.handleProxyRequest(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://cachehead.test/events", nil), "http")
	}
	if sseHits.Load() != 2 {
		t.Fatalf("expected SSE requests to bypass cache (2 hits), got %d", sseHits.Load())
	}

	// 3. Verify X-Forwarded-Proto and X-Forwarded-Host when addOrigin=true, and safe Sock5 nil Client.Cnf
	var gotProto, gotXFH string
	bOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProto = r.Header.Get("X-Forwarded-Proto")
		gotXFH = r.Header.Get("X-Forwarded-Host")
		_, _ = w.Write([]byte("ok"))
	}))
	defer bOrigin.Close()
	_ = db.NewHost(&file.Host{
		Id:       21,
		Host:     "proto.test",
		Scheme:   "all",
		Location: "/",
		Client:   cli,
		Flow:     &file.Flow{},
		Target:   &file.Target{TargetStr: strings.TrimPrefix(bOrigin.URL, "http://")},
	})
	hsProto := NewHttp(nil, nil, 0, 0, false, 0, true)
	hsProto.Bridge = dialBridge{}
	hsProto.handleProxyRequest(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://proto.test/", nil), "https")
	if gotProto != "https" || gotXFH != "proto.test" {
		t.Fatalf("expected X-Forwarded-Proto=https & X-Forwarded-Host=proto.test, got %q / %q", gotProto, gotXFH)
	}

	nilCnfTask := &file.Tunnel{
		Id:     9,
		Mode:   "socks5",
		Client: &file.Client{Id: 9, Status: true}, // Cnf is nil
	}
	s5 := NewSock5ModeServer(dialBridge{}, nilCnfTask)
	sp1, cp1 := net.Pipe()
	doneS5 := make(chan struct{})
	go func() {
		s5.HandleConn(sp1)
		close(doneS5)
	}()
	_, _ = cp1.Write([]byte{5, 1, 0})
	var gre [2]byte
	_, _ = io.ReadFull(cp1, gre[:])
	_, _ = cp1.Write([]byte{5, 2, 0}) // BIND command (unsupported -> closes cleanly without panic)
	_, _ = io.ReadAll(cp1)
	_ = cp1.Close()
	<-doneS5

	// 4. ProcessHttp CONNECT must NOT emit "200 Connection established" if bridge SendLinkInfo fails
	failBridge := failDialBridge{}
	httpProxyTask := &file.Tunnel{
		Id:     10,
		Mode:   "httpProxy",
		Client: &file.Client{Id: 10, Status: true}, // also tests nil Cnf & nil Target
	}
	hpSrv := NewTunnelModeServer(ProcessHttp, failBridge, httpProxyTask)
	hs1, hc1 := net.Pipe()
	doneHP := make(chan error, 1)
	go func() {
		doneHP <- ProcessHttp(conn.NewConn(hs1), hpSrv)
	}()
	_, _ = hc1.Write([]byte("CONNECT blocked.example.com:443 HTTP/1.1\r\nHost: blocked.example.com:443\r\n\r\n"))
	gotReply, _ := io.ReadAll(hc1)
	_ = hc1.Close()
	if err := <-doneHP; err == nil {
		t.Fatal("expected error from ProcessHttp when SendLinkInfo fails")
	}
	if strings.Contains(string(gotReply), "200 Connection established") {
		t.Fatalf("ProcessHttp sent fake 200 Connection established before dialing target: %q", string(gotReply))
	}
}

type failDialBridge struct{}

func (failDialBridge) SendLinkInfo(_ int, _ *conn.Link, _ *file.Tunnel) (net.Conn, error) {
	return nil, io.ErrUnexpectedEOF
}

type protoDialBridge struct{}

func (protoDialBridge) SendLinkInfo(_ int, link *conn.Link, _ *file.Tunnel) (net.Conn, error) {
	if link != nil && link.ConnType == "udp" {
		return net.Dial("udp", link.Host)
	}
	return net.Dial("tcp", link.Host)
}

func TestHTTPAndUDPProxyNilSafetyAndMultiTarget(t *testing.T) {
	db := file.InitDbForTest(t.TempDir())

	// 1. Host with nil Client returns 502 instead of panicking
	_ = db.NewHost(&file.Host{
		Id:       30,
		Host:     "nilcli.test",
		Scheme:   "all",
		Location: "/",
		Target:   &file.Target{TargetStr: "127.0.0.1:80"},
	})
	hs := NewHttp(nil, nil, 0, 0, false, 0, false)
	hs.Bridge = dialBridge{}
	rrNil := httptest.NewRecorder()
	hs.handleProxyRequest(rrNil, httptest.NewRequest(http.MethodGet, "http://nilcli.test/", nil), "http")
	if rrNil.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for host with nil Client, got %d", rrNil.Code)
	}

	// 2. Host whose Client has Cnf==nil proxies cleanly without panicking
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok-nil-cnf"))
	}))
	defer backend.Close()
	cNilCnf := &file.Client{Id: 31, VerifyKey: "vk-proxy-31", Status: true, Cnf: nil, Flow: &file.Flow{}}
	_ = db.NewClient(cNilCnf)
	defer func() { _ = db.DelClient(cNilCnf.Id) }()
	cNilCnf.Cnf = nil
	_ = db.NewHost(&file.Host{
		Id:       31,
		Host:     "nilcnf.test",
		Scheme:   "all",
		Location: "/",
		Client:   cNilCnf,
		Target:   &file.Target{TargetStr: strings.TrimPrefix(backend.URL, "http://")},
	})
	rrCnf := httptest.NewRecorder()
	hs.handleProxyRequest(rrCnf, httptest.NewRequest(http.MethodGet, "http://nilcnf.test/", nil), "http")
	if rrCnf.Code != http.StatusOK || rrCnf.Body.String() != "ok-nil-cnf" {
		t.Fatalf("expected 200 ok-nil-cnf, got %d %q", rrCnf.Code, rrCnf.Body.String())
	}

	// 3. UdpModeServer handles nil Flow, nil Client.Cnf, and newline-delimited multi-target TargetStr
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 256)
		n, addr, err := echoConn.ReadFromUDP(buf)
		if err == nil {
			_, _ = echoConn.WriteToUDP([]byte("echo:"+string(buf[:n])), addr)
		}
	}()

	srvListen, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp server: %v", err)
	}
	defer srvListen.Close()

	peerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen peer udp: %v", err)
	}
	defer peerUDP.Close()

	udpTask := &file.Tunnel{
		Id:     32,
		Mode:   "udp",
		Flow:   nil,
		Client: &file.Client{Id: 32, Status: true, Cnf: nil},
		Target: &file.Target{TargetStr: echoConn.LocalAddr().String() + "\n" + echoConn.LocalAddr().String()},
	}
	udpSrv := NewUdpModeServer(protoDialBridge{}, udpTask)
	udpSrv.mu.Lock()
	udpSrv.listener = srvListen
	udpSrv.mu.Unlock()
	defer udpSrv.Close()

	clientUDPAddr := peerUDP.LocalAddr().(*net.UDPAddr)
	doneUDP := make(chan struct{})
	go func() {
		defer close(doneUDP)
		udpSrv.process(clientUDPAddr, []byte("ping-udp"))
	}()

	_ = peerUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	udpResp := make([]byte, 64)
	n, _, err := peerUDP.ReadFromUDP(udpResp)
	if err != nil {
		t.Fatalf("peerUDP ReadFromUDP: %v", err)
	}
	if string(udpResp[:n]) != "echo:ping-udp" {
		t.Fatalf("expected 'echo:ping-udp', got %q", string(udpResp[:n]))
	}
	_ = udpSrv.Close()
	<-doneUDP
}

func TestHttpOrTLSListenerPeeksTLSAndPlainHTTP(t *testing.T) {
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "web.pem")
	keyPath := filepath.Join(tmp, "web.key")
	cert, generated, err := crypt.EnsureWebTLSCert(certPath, keyPath, []string{"127.0.0.1"})
	if err != nil || !generated {
		t.Fatalf("EnsureWebTLSCert: generated=%v err=%v", generated, err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	wrapped := newHttpOrTLSListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	defer wrapped.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil {
				w.Header().Set("Location", "https://"+r.Host+r.URL.RequestURI())
				w.WriteHeader(http.StatusPermanentRedirect)
				return
			}
			_, _ = w.Write([]byte("https-ok"))
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.Serve(wrapped)
	}()
	defer srv.Close()

	addr := rawLn.Addr().String()

	// 1. HTTPS client gets 200 "https-ok"
	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	respHTTPS, err := httpsClient.Get("https://" + addr + "/login/index")
	if err != nil {
		t.Fatalf("HTTPS GET failed: %v", err)
	}
	bodyHTTPS, _ := io.ReadAll(respHTTPS.Body)
	_ = respHTTPS.Body.Close()
	if respHTTPS.StatusCode != http.StatusOK || string(bodyHTTPS) != "https-ok" {
		t.Fatalf("expected 200 https-ok, got %d %q", respHTTPS.StatusCode, string(bodyHTTPS))
	}

	// 2. Plain HTTP client gets 308 redirect (never served app content over HTTP)
	plainClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	respHTTP, err := plainClient.Get("http://" + addr + "/login/index")
	if err != nil {
		t.Fatalf("plain HTTP GET failed: %v", err)
	}
	_ = respHTTP.Body.Close()
	if respHTTP.StatusCode != http.StatusPermanentRedirect || respHTTP.Header.Get("Location") != "https://"+addr+"/login/index" {
		t.Fatalf("expected 308 redirect to https://%s/login/index, got %d loc=%q", addr, respHTTP.StatusCode, respHTTP.Header.Get("Location"))
	}
}

func TestHTTPCacheAcceptEncodingIsolationAndVaryCheck(t *testing.T) {
	db := file.InitDbForTest(t.TempDir())
	var hits atomic.Int32
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte("GZIP_PAYLOAD_DATA"))
	_ = zw.Close()
	realGzip := gzBuf.Bytes()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/vary-origin" {
			w.Header().Set("Vary", "Origin")
			_, _ = w.Write([]byte("origin=" + r.Header.Get("Origin")))
			return
		}
		w.Header().Set("Vary", "Accept-Encoding")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(realGzip)
			return
		}
		_, _ = w.Write([]byte("PLAIN_BYTES"))
	}))
	defer backend.Close()

	c := &file.Client{Id: 70, VerifyKey: "vk-enc-70", Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = db.NewClient(c)
	defer func() { _ = db.DelClient(c.Id) }()
	_ = db.NewHost(&file.Host{
		Id:       70,
		Host:     "enc.test",
		Scheme:   "all",
		Location: "/",
		Client:   c,
		Flow:     &file.Flow{},
		Target:   &file.Target{TargetStr: strings.TrimPrefix(backend.URL, "http://")},
	})

	hs := NewHttp(nil, nil, 0, 0, true, 32, false)
	hs.Bridge = dialBridge{}

	// 1. Gzip client caches compressed GZIP_PAYLOAD_DATA
	reqGzip := httptest.NewRequest(http.MethodGet, "http://enc.test/asset.js", nil)
	reqGzip.Header.Set("Accept-Encoding", "gzip, deflate")
	rrGzip := httptest.NewRecorder()
	hs.handleProxyRequest(rrGzip, reqGzip, "http")
	if rrGzip.Code != http.StatusOK || rrGzip.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzipped 200 response, got %d headers=%v", rrGzip.Code, rrGzip.Header())
	}

	// 2. Non-gzip client must NOT receive cached gzipped bytes
	reqPlain := httptest.NewRequest(http.MethodGet, "http://enc.test/asset.js", nil)
	rrPlain := httptest.NewRecorder()
	hs.handleProxyRequest(rrPlain, reqPlain, "http")
	if rrPlain.Body.String() != "PLAIN_BYTES" || rrPlain.Header().Get("Content-Encoding") != "" {
		t.Fatalf("cache encoding poisoning: plain client received %q headers=%v", rrPlain.Body.String(), rrPlain.Header())
	}

	// 3. Vary: Origin must not be cached across origins
	reqO1 := httptest.NewRequest(http.MethodGet, "http://enc.test/vary-origin", nil)
	reqO1.Header.Set("Origin", "https://a.test")
	rrO1 := httptest.NewRecorder()
	hs.handleProxyRequest(rrO1, reqO1, "http")

	reqO2 := httptest.NewRequest(http.MethodGet, "http://enc.test/vary-origin", nil)
	reqO2.Header.Set("Origin", "https://b.test")
	rrO2 := httptest.NewRecorder()
	hs.handleProxyRequest(rrO2, reqO2, "http")
	if rrO2.Body.String() != "origin=https://b.test" {
		t.Fatalf("Vary: Origin leaked cached origin response: %q", rrO2.Body.String())
	}
}

func TestP2PServerNonBlockingAsyncWaitersAndCacheDirectivesAndMultiRecordSNI(t *testing.T) {
	// 1. P2PServer: 70 unpaired VISITOR calls must NOT block 64 dispatch workers from handling PROVIDER
	db := file.InitDbForTest(t.TempDir())
	c := &file.Client{Id: 80, VerifyKey: "vk-p2p-80", Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = db.NewClient(c)
	defer func() { _ = db.DelClient(c.Id) }()

	p2pKey := "p2p-async-test-pw"
	_ = db.NewTask(&file.Tunnel{
		Id:       80,
		Mode:     "p2p",
		Status:   true,
		Password: p2pKey,
		Client:   c,
		Target:   &file.Target{TargetStr: "127.0.0.1:22"},
	})

	p2pSrv := NewP2PServer(0)
	defer p2pSrv.Close()
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	p2pSrv.listenerMu.Lock()
	p2pSrv.listener = l
	p2pSrv.listenerMu.Unlock()

	visConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("vis udp: %v", err)
	}
	defer visConn.Close()
	provConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("prov udp: %v", err)
	}
	defer provConn.Close()

	md5Pwd := crypt.Md5(p2pKey)
	for i := 0; i < 70; i++ {
		p2pSrv.handleP2P(visConn.LocalAddr().(*net.UDPAddr), md5Pwd+"*#*p2pv")
	}
	// If workers were blocked, handleP2P(provider) would stall; here it notifies async waiter immediately!
	p2pSrv.handleP2P(provConn.LocalAddr().(*net.UDPAddr), md5Pwd+"*#*p2pp")

	_ = visConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 128)
	n, _, err := visConn.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != provConn.LocalAddr().String() {
		t.Fatalf("expected async P2P exchange %q, got %q (err=%v)", provConn.LocalAddr().String(), string(buf[:n]), err)
	}

	// 2. isCacheableResponse rejects max-age=0, s-maxage=0, must-revalidate, and expired Expires (Finding #11)
	if isCacheableResponse(&http.Response{StatusCode: 200, Header: http.Header{"Cache-Control": {"public, max-age=0"}}, Body: http.NoBody}) {
		t.Fatal("max-age=0 must not be cacheable")
	}
	if isCacheableResponse(&http.Response{StatusCode: 200, Header: http.Header{"Cache-Control": {"must-revalidate"}}, Body: http.NoBody}) {
		t.Fatal("must-revalidate must not be cacheable")
	}
	if isCacheableResponse(&http.Response{StatusCode: 200, Header: http.Header{"Expires": {"Wed, 21 Oct 2015 07:28:00 GMT"}}, Body: http.NoBody}) {
		t.Fatal("expired Expires header must not be cacheable")
	}

	// 3. Multi-record fragmented TLS ClientHello SNI extraction (Finding #12)
	s1, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	// Capture a real ClientHello emitted by crypto/tls and split it into 2 TLS Handshake records
	cap1, cap2 := net.Pipe()
	go func() {
		tc := tls.Client(cap1, &tls.Config{ServerName: "multi.record.example", InsecureSkipVerify: true})
		_ = tc.Handshake()
		_ = cap1.Close()
	}()
	var recHdr [5]byte
	_, _ = io.ReadFull(cap2, recHdr[:])
	recLen := int(recHdr[3])<<8 | int(recHdr[4])
	payload := make([]byte, recLen)
	_, _ = io.ReadFull(cap2, payload)
	_ = cap2.Close()

	splitAt := len(payload) / 2
	part1 := payload[:splitAt]
	part2 := payload[splitAt:]
	go func() {
		r1 := append([]byte{0x16, recHdr[1], recHdr[2], byte(len(part1) >> 8), byte(len(part1))}, part1...)
		r2 := append([]byte{0x16, recHdr[1], recHdr[2], byte(len(part2) >> 8), byte(len(part2))}, part2...)
		_, _ = s1.Write(r1)
		_, _ = s1.Write(r2)
	}()
	gotSNI, rawRead := GetServerNameFromClientHello(s2)
	if gotSNI != "multi.record.example" || len(rawRead) != 5+len(part1)+5+len(part2) {
		t.Fatalf("multi-record SNI failed: got %q rawLen=%d", gotSNI, len(rawRead))
	}
}

func TestProxyAuthRateLimitSocks5UdpRacesAndSNINonRootCert(t *testing.T) {
	// 1. HTTP forward proxy Auth brute-force rate limit (blocks after 20 failures with 429)
	bs := NewBaseServer(dialBridge{}, &file.Tunnel{})
	for i := 0; i < 20; i++ {
		c1, c2 := net.Pipe()
		req := httptest.NewRequest(http.MethodConnect, "http://example.com:443", nil)
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:wrong")))
		go func() {
			_, _ = io.ReadAll(c1)
			_ = c1.Close()
		}()
		_ = bs.Auth(req, conn.NewConn(c2), "u", "correct")
	}
	cBlk1, cBlk2 := net.Pipe()
	reqValid := httptest.NewRequest(http.MethodConnect, "http://example.com:443", nil)
	reqValid.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:correct")))
	doneBlk := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(cBlk1)
		_ = cBlk1.Close()
		doneBlk <- string(b)
	}()
	if err := bs.Auth(reqValid, conn.NewConn(cBlk2), "u", "correct"); err == nil {
		t.Fatal("expected HTTP proxy auth to block after 20 failures")
	}
	if resp := <-doneBlk; !strings.Contains(resp, "429 Too Many Requests") {
		t.Fatalf("expected 429 Too Many Requests response, got %q", resp)
	}

	// 2. SOCKS5 Auth brute-force rate limit
	s5 := NewSock5ModeServer(dialBridge{}, &file.Tunnel{
		Client: &file.Client{Id: 1, Cnf: &file.Config{U: "suser", P: "spass"}},
		Target: &file.Target{},
		Flow:   &file.Flow{},
	})
	for i := 0; i < 20; i++ {
		a, b := net.Pipe()
		go func() {
			_, _ = a.Write([]byte{1, 5, 's', 'u', 's', 'e', 'r', 5, 'w', 'r', 'o', 'n', 'g'})
			_, _ = io.ReadAll(a)
			_ = a.Close()
		}()
		_ = s5.Auth(b)
		_ = b.Close()
	}
	a2, b2 := net.Pipe()
	go func() {
		var rep [2]byte
		_, _ = io.ReadFull(a2, rep[:])
		_ = a2.Close()
	}()
	if err := s5.Auth(b2); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("expected SOCKS5 auth to block after 20 failures, got %v", err)
	}
	_ = b2.Close()

	// 3. Concurrent Task mutation vs Sock5ModeServer / UdpModeServer reads (race test)
	raceTask := &file.Tunnel{
		Id:       91,
		Mode:     "socks5",
		ServerIp: "127.0.0.1",
		Port:     0,
		Client:   &file.Client{Id: 91, Status: true, Cnf: &file.Config{U: "u", P: "p"}, Flow: &file.Flow{}},
		Target:   &file.Target{TargetStr: "127.0.0.1:80"},
		Flow:     &file.Flow{},
	}
	s5Race := NewSock5ModeServer(dialBridge{}, raceTask)
	udpRace := NewUdpModeServer(dialBridge{}, raceTask)
	var rwg sync.WaitGroup
	rwg.Add(3)
	go func() {
		defer rwg.Done()
		for i := 0; i < 50; i++ {
			raceTask.Lock()
			raceTask.ServerIp = "127.0.0.1"
			raceTask.Flow = &file.Flow{}
			raceTask.Unlock()
		}
	}()
	go func() {
		defer rwg.Done()
		for i := 0; i < 20; i++ {
			p1, p2 := net.Pipe()
			go func() {
				_, _ = p1.Write([]byte{5, 1, UserPassAuth})
				var g [2]byte
				_, _ = io.ReadFull(p1, g[:])
				_ = p1.Close()
			}()
			s5Race.HandleConn(p2)
			_ = p2.Close()
		}
	}()
	go func() {
		defer rwg.Done()
		_ = udpRace.Start()
	}()
	time.Sleep(40 * time.Millisecond)
	_ = udpRace.Close()
	rwg.Wait()

	// 4. HttpsServer.getCertificate resolves custom cert for non-root Location (/api)
	db := file.InitDbForTest(t.TempDir())
	tmpCertDir := t.TempDir()
	certPath := filepath.Join(tmpCertDir, "api.pem")
	keyPath := filepath.Join(tmpCertDir, "api.key")
	expectedCert, _, err := crypt.EnsureWebTLSCert(certPath, keyPath, []string{"nonroot.sni.test"})
	if err != nil {
		t.Fatalf("EnsureWebTLSCert: %v", err)
	}
	// Ensure default cert does not exist so fallback would fail
	_ = os.Remove(filepath.Join(tmpCertDir, "missing.pem"))
	_ = db.NewHost(&file.Host{
		Id:           92,
		Host:         "nonroot.sni.test",
		Location:     "/api",
		Scheme:       "https",
		CertFilePath: certPath,
		KeyFilePath:  keyPath,
		Client:       &file.Client{Id: 92, Status: true},
		Target:       &file.Target{TargetStr: "127.0.0.1:8080"},
	})
	hs := NewHttpsServer(nil, nil, false, 0)
	gotCert, err := hs.getCertificate(&tls.ClientHelloInfo{ServerName: "nonroot.sni.test"})
	if err != nil || gotCert == nil || !bytes.Equal(gotCert.Certificate[0], expectedCert.Certificate[0]) {
		t.Fatalf("expected non-root Location host cert for SNI nonroot.sni.test, got err=%v", err)
	}
	_ = common.CONN_TCP
}
