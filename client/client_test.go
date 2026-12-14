package client

import (
	"bufio"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/config"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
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

func TestP2PProviderTargetPolicyUDPPacketAuthAndStartFromFileCleanup(t *testing.T) {
	// 1. P2P target allowlisting & udp5 restriction
	policy := &conn.P2PSessionMeta{
		Targets:   []string{"127.0.0.1:22"},
		AllowUDP5: false,
	}
	if !isP2PLinkAllowed(conn.NewLink("tcp", "127.0.0.1:22", false, false, "1.2.3.4:5", false), policy) {
		t.Fatal("expected configured target 127.0.0.1:22 to be allowed")
	}
	if isP2PLinkAllowed(conn.NewLink("tcp", "192.168.1.10:3306", false, false, "1.2.3.4:5", false), policy) {
		t.Fatal("expected arbitrary internal target to be rejected")
	}
	if isP2PLinkAllowed(conn.NewLink("udp5", "", false, false, "1.2.3.4:5", false), policy) {
		t.Fatal("expected udp5 to be rejected unless explicitly allowed")
	}
	if !isP2PLinkAllowed(conn.NewLink("udp5", "", false, false, "1.2.3.4:5", false), &conn.P2PSessionMeta{AllowUDP5: true}) {
		t.Fatal("expected udp5 when AllowUDP5=true")
	}

	// handleChanWithPolicy closes disallowed stream immediately without dialing
	s1, c1 := net.Pipe()
	donePolicy := make(chan struct{})
	cli := NewRPClient("127.0.0.1:1", "vkey", "tcp", "", nil, 10)
	go func() {
		cli.handleChanWithPolicy(s1, policy)
		close(donePolicy)
	}()
	_, _ = conn.NewConn(c1).SendInfo(conn.NewLink("tcp", "10.0.0.1:80", false, false, "1.2.3.4:5", false), "")
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c1.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected handleChanWithPolicy to close disallowed stream")
	}
	_ = c1.Close()
	<-donePolicy

	// 2. UDP hole-punching HMAC packet auth
	md5Pwd := crypt.Md5("p2p-secret")
	nonce := "nonce-abc-123"
	now := time.Now()
	validPkt := buildP2PPacket(common.WORK_P2P_CONNECT, md5Pwd, nonce, now.Unix())
	if flag, ok := verifyP2PPacket(validPkt, md5Pwd, nonce, now); !ok || flag != common.WORK_P2P_CONNECT {
		t.Fatalf("expected valid HMAC P2P packet to verify, got flag=%q ok=%v", flag, ok)
	}
	if _, ok := verifyP2PPacket([]byte(common.WORK_P2P_CONNECT), md5Pwd, nonce, now); ok {
		t.Fatal("expected static 4-byte P2P packet to be rejected")
	}
	if _, ok := verifyP2PPacket(validPkt, crypt.Md5("wrong"), nonce, now); ok {
		t.Fatal("expected wrong key P2P packet to be rejected")
	}
	if _, ok := verifyP2PPacket(validPkt, md5Pwd, "wrong-nonce", now); ok {
		t.Fatal("expected wrong nonce P2P packet to be rejected")
	}
	if _, ok := verifyP2PPacket(validPkt, md5Pwd, nonce, now.Add(2*time.Minute)); ok {
		t.Fatal("expected expired P2P packet to be rejected")
	}

	// 3. StartFromFile cleans up local file servers if a later NEW_TASK fails
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock bridge: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			sc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				cc := conn.NewConn(raw)
				_, _ = cc.GetShortContent(3)
				_, _ = cc.GetShortLenContent()
				_, _ = cc.GetShortLenContent()
				_, _ = cc.Write([]byte(crypt.Md5(version.GetVersion())))
				prefix, _ := cc.GetShortContent(4)
				if string(prefix) == common.BRIDGE_CHALLENGE {
					_, _ = cc.Write([]byte("12345678901234567890123456789012"))
					_, _ = cc.GetShortContent(64)
				} else {
					_, _ = cc.GetShortContent(28)
				}
				_, _ = cc.Write([]byte(common.VERIFY_SUCCESS))
				flag, _ := cc.ReadFlag()
				if flag == common.WORK_CONFIG {
					_ = binary.Write(raw, binary.LittleEndian, false)
					// 1st NEW_TASK ("file") -> OK; 2nd NEW_TASK ("tcp") -> FAIL
					if _, err := cc.ReadFlag(); err == nil {
						_, _ = cc.GetTaskInfo()
						_ = cc.WriteAddOk()
					}
					if _, err := cc.ReadFlag(); err == nil {
						_, _ = cc.GetTaskInfo()
						_ = cc.WriteAddFail()
					}
				}
			}(sc)
		}
	}()

	tmp := t.TempDir()
	serveDir := filepath.Join(tmp, "files")
	_ = os.MkdirAll(serveDir, 0755)
	cfgPath := filepath.Join(tmp, "npc.conf")
	cfg := "[common]\nserver_addr=" + ln.Addr().String() + "\nconn_type=tcp\nvkey=testvkey\nauto_reconnection=false\n\n[f1]\nmode=file\nserver_port=19001\nlocal_path=" + serveDir + "\n\n[t2]\nmode=tcp\nserver_port=19002\ntarget_addr=127.0.0.1:80\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatalf("write npc.conf: %v", err)
	}
	StartFromFile(cfgPath)
	lock.RLock()
	remainingFileSvrs := len(fileServer)
	lock.RUnlock()
	if remainingFileSvrs != 0 {
		t.Fatalf("expected CloseLocalServer to clean up fileServer after midway NEW_TASK failure, got %d", remainingFileSvrs)
	}
}
