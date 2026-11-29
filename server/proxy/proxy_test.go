package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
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
	srv.bridge = dialBridge{}
	srv.errorContent = []byte("custom 404")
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
	go srv.handleConn(c2)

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
