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
