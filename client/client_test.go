package client

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/config"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
)

func TestNewHttpProxyConnWithoutUserInfo(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()

	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	}()

	u, _ := url.Parse("http://" + l.Addr().String()) // u.User is nil
	conn, err := NewHttpProxyConn(u, "example.com:8024")
	if err != nil {
		t.Fatalf("NewHttpProxyConn without user info failed: %v", err)
	}
	_ = conn.Close()
}

func TestGetNextAddrAndIntervalIPv6(t *testing.T) {
	next, err := getNextAddr("[2001:db8::1]:6000", 2)
	if err != nil || next != "[2001:db8::1]:6002" {
		t.Fatalf("getNextAddr IPv6 = %q, err=%v", next, err)
	}
	iv, err := getAddrInterval("[::1]:6000", "[::1]:6002", "[::1]:6004")
	if err != nil || iv != 2 {
		t.Fatalf("getAddrInterval IPv6 = %d, err=%v", iv, err)
	}
}

func TestHealthCheckHTTPClosesBodyAndTracksFailures(t *testing.T) {
	var okStatus atomic.Bool
	okStatus.Store(false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if okStatus.Load() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	h := &file.Health{
		HealthCheckType:     "http",
		HealthCheckTarget:   addr,
		HttpHealthUrl:       "/health",
		HealthCheckTimeout:  2,
		HealthMaxFail:       2,
		HealthCheckInterval: 1,
		HealthMap:           make(map[string]int),
	}

	check(h)
	check(h)
	h.Lock()
	fails := h.HealthMap[addr]
	h.Unlock()
	if fails != 2 {
		t.Fatalf("expected 2 failures, got %d", fails)
	}

	okStatus.Store(true)
	check(h)
	h.Lock()
	failsAfter := h.HealthMap[addr]
	h.Unlock()
	if failsAfter != 0 {
		t.Fatalf("expected failure counter reset to 0 after recovery, got %d", failsAfter)
	}
}

func TestTRPClientCloseIsolatedPerInstance(t *testing.T) {
	c1 := NewRPClient("127.0.0.1:1", "vkey1", "tcp", "", nil, 10)
	c2 := NewRPClient("127.0.0.1:1", "vkey2", "tcp", "", nil, 10)
	c1.Close()
	if !c1.closed.Load() {
		t.Fatal("expected c1.closed to be true after Close")
	}
	if c2.closed.Load() {
		t.Fatal("closing c1 must NOT close independent client c2")
	}
	c2.Close()
}

func TestNewConnVersionMismatchReturnsError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()

	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Consume header + version strings, then send a wrong 32-byte md5 hash
		buf := make([]byte, 128)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("00000000000000000000000000000000"))
	}()

	nc, err := NewConn("tcp", "testvkey", l.Addr().String(), "main", "")
	if err == nil || nc != nil {
		t.Fatalf("expected non-nil error and nil conn on version mismatch, got conn=%v err=%v", nc, err)
	}
}

func TestHealthSchedulerSubsecondTimestampUdpAddrEqualAndLocalIP(t *testing.T) {
	// 1. heathCheck with fractional-second wall time must fire checks and keep running until replaced
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if time.Now().Nanosecond() < 150_000_000 {
		time.Sleep(150 * time.Millisecond)
	}
	h := &file.Health{
		HealthCheckType:     "http",
		HealthCheckTarget:   strings.TrimPrefix(srv.URL, "http://"),
		HttpHealthUrl:       "/",
		HealthCheckTimeout:  1,
		HealthCheckInterval: 1,
		HealthMaxFail:       2,
	}
	heathCheck([]*file.Health{h}, nil)
	deadline := time.Now().Add(2500 * time.Millisecond)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if hits.Load() == 0 {
		heathCheck(nil, nil)
		t.Fatal("expected health scheduler to execute check without prematurely exiting on Unix() truncation")
	}
	healthMu.Lock()
	running := isStart
	healthMu.Unlock()
	if !running {
		t.Fatal("expected health scheduler to remain active")
	}
	heathCheck(nil, nil)
	healthMu.Lock()
	runningAfterStop := isStart
	healthMu.Unlock()
	if runningAfterStop {
		t.Fatal("expected empty heathCheck replacement to stop active scheduler")
	}

	// 2. udpAddrEqual matches IPv4 and IPv4-mapped IPv6 addresses
	v4 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 6000}
	v4Mapped := &net.UDPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 6000}
	diffPort := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 6001}
	if !udpAddrEqual(v4, v4Mapped) || udpAddrEqual(v4, diffPort) {
		t.Fatal("udpAddrEqual failed IP/port matching check")
	}

	// 3. StartLocalServer honors custom local_ip and handles nil Client/Cnf
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc ephemeral port: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	go func() {
		_ = StartLocalServer(&config.LocalServer{
			Type:     "secret",
			Ip:       "127.0.0.1",
			Port:     port,
			Password: "local-ip-secret-pw",
		}, &config.CommonConfig{})
	}()
	defer CloseLocalServer()

	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		lock.RLock()
		n := len(LocalServer)
		var bound string
		if n > 0 {
			bound = LocalServer[0].Addr().String()
		}
		lock.RUnlock()
		if n > 0 {
			if !strings.HasPrefix(bound, "127.0.0.1:") {
				t.Fatalf("expected StartLocalServer to bind to 127.0.0.1, got %s", bound)
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("timed out waiting for StartLocalServer to bind listener")
}

func TestP2PSessionIsolationPerLocalServer(t *testing.T) {
	s1 := newP2PSession()
	s2 := newP2PSession()

	c1a, c1b := net.Pipe()
	c2a, c2b := net.Pipe()
	defer c1a.Close()
	defer c1b.Close()
	defer c2a.Close()
	defer c2b.Close()

	s1.mu.Lock()
	s1.udpConn = c1a
	s1.udpConnStatus = true
	s1.mu.Unlock()

	s2.mu.Lock()
	s2.udpConn = c2a
	s2.udpConnStatus = true
	s2.mu.Unlock()

	s1.close()
	s2.mu.RLock()
	s2Connected := s2.udpConnStatus && s2.udpConn == c2a
	s2.mu.RUnlock()
	if !s2Connected {
		t.Fatal("closing p2pSession s1 affected independent p2pSession s2")
	}
	s2.close()
}
