package server_test

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/bridge"
	"github.com/Ning0v0/NPS_Rebuild/client"
	"github.com/Ning0v0/NPS_Rebuild/lib/config"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/Ning0v0/NPS_Rebuild/server/proxy"
	beego "github.com/beego/beego/v2/server/web"
)

func allocFreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocFreeUDPPort: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func alloc3ConsecutiveUDPPorts(t *testing.T) int {
	t.Helper()
	for attempt := 0; attempt < 30; attempt++ {
		base := allocFreeUDPPort(t)
		if base <= 1024 || base > 65500 {
			continue
		}
		p1, err1 := net.ListenPacket("udp", fmt.Sprintf("0.0.0.0:%d", base))
		if err1 != nil {
			continue
		}
		p2, err2 := net.ListenPacket("udp", fmt.Sprintf("0.0.0.0:%d", base+1))
		if err2 != nil {
			_ = p1.Close()
			continue
		}
		p3, err3 := net.ListenPacket("udp", fmt.Sprintf("0.0.0.0:%d", base+2))
		if err3 != nil {
			_ = p1.Close()
			_ = p2.Close()
			continue
		}
		_ = p1.Close()
		_ = p2.Close()
		_ = p3.Close()
		return base
	}
	t.Fatal("failed to allocate 3 consecutive free UDP ports")
	return 0
}

func start3P2PServers(t *testing.T) (int, func()) {
	t.Helper()
	for attempt := 0; attempt < 10; attempt++ {
		base := alloc3ConsecutiveUDPPorts(t)
		srvs := make([]*proxy.P2PServer, 3)
		dones := make([]chan struct{}, 3)
		var bindErr error
		for off := 0; off < 3; off++ {
			ps := proxy.NewP2PServer(base + off)
			done := make(chan struct{})
			srvs[off] = ps
			dones[off] = done
			go func(s *proxy.P2PServer, d chan struct{}) {
				defer close(d)
				_ = s.Start()
			}(ps, done)
		}
		for off := 0; off < 3; off++ {
			if err := srvs[off].WaitReady(); err != nil && bindErr == nil {
				bindErr = err
			}
		}
		if bindErr == nil {
			return base, func() {
				for off := 0; off < 3; off++ {
					_ = srvs[off].Close()
					select {
					case <-dones[off]:
					case <-time.After(2 * time.Second):
					}
				}
			}
		}
		for off := 0; off < 3; off++ {
			_ = srvs[off].Close()
			select {
			case <-dones[off]:
			case <-time.After(2 * time.Second):
			}
		}
	}
	t.Fatal("failed to start 3 consecutive P2P UDP servers")
	return 0, func() {}
}

func startUDPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func allocFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocFreePort: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func startTCPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return l.Addr().String(), func() { _ = l.Close() }
}

func startTestBridge(t *testing.T, port int, tp string) func() {
	t.Helper()
	server.ResetStopSignal()
	server.Bridge = bridge.NewTunnel(port, tp, false, &server.RunList, 30)
	bridgeDone := make(chan struct{})
	dealDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		_ = server.Bridge.StartTunnel()
	}()
	go func() {
		defer close(dealDone)
		server.DealBridgeTask()
	}()
	cleanup := func() {
		server.Shutdown()
		select {
		case <-bridgeDone:
		case <-time.After(3 * time.Second):
		}
		select {
		case <-dealDone:
		case <-time.After(3 * time.Second):
		}
	}
	readyErrCh := make(chan error, 1)
	go func() {
		readyErrCh <- server.Bridge.WaitReady()
	}()
	select {
	case err := <-readyErrCh:
		if err != nil {
			cleanup()
			t.Fatalf("bridge failed to bind %s:%d: %v", tp, port, err)
		}
	case <-time.After(5 * time.Second):
		cleanup()
		t.Fatalf("bridge did not become ready on %s:%d within 5s", tp, port)
	}
	return cleanup
}

func waitBridgeClientReady(t *testing.T, clientID int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if server.Bridge.IsClientTunnelReady(clientID) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("npc client %d tunnel did not become ready within %v", clientID, timeout)
}

func TestEndToEndServerClientTCPCryptCompressSocks5AndHTTP(t *testing.T) {
	crypt.InitTls()

	bridgePort := allocFreePort(t)
	tcpTunnelPort := allocFreePort(t)
	socks5Port := allocFreePort(t)
	httpProxyPort := allocFreePort(t)

	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	confBody := fmt.Sprintf(`
appname = nps
runmode = dev
bridge_type = tcp
bridge_ip = 127.0.0.1
bridge_port = %d
http_proxy_ip = 127.0.0.1
http_proxy_port = %d
https_proxy_port = 0
web_port = 0
`, bridgePort, httpProxyPort)
	confPath := filepath.Join(confDir, "nps.conf")
	if err := os.WriteFile(confPath, []byte(confBody), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}

	db := file.InitDbForTest(tmp)
	connection.InitConnectionService()

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Backend", "ok")
		_, _ = fmt.Fprintf(w, "method=%s path=%s body=%s", r.Method, r.URL.Path, string(body))
	}))
	defer httpBackend.Close()
	httpBackendAddr := strings.TrimPrefix(httpBackend.URL, "http://")

	const testVKey = "e2etestverifykey1"
	cliRecord := &file.Client{
		Id:        101,
		VerifyKey: testVKey,
		Status:    true,
		Cnf: &file.Config{
			U:        "socksuser",
			P:        "sockspass",
			Crypt:    true,
			Compress: true,
		},
		Flow: &file.Flow{},
	}
	if err := db.NewClient(cliRecord); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cliRecord.Rate.Stop()

	// Start Bridge + DealBridgeTask
	stopBridge := startTestBridge(t, bridgePort, "tcp")
	defer stopBridge()

	// Wait for bridge listener to accept TCP
	bridgeAddr := fmt.Sprintf("127.0.0.1:%d", bridgePort)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if probe, err := net.DialTimeout("tcp", bridgeAddr, 100*time.Millisecond); err == nil {
			_ = probe.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Start real NPC client
	npcClient := client.NewRPClient(bridgeAddr, testVKey, "tcp", "", nil, 30)
	npcDone := make(chan struct{})
	go func() {
		npcClient.Start()
		close(npcDone)
	}()
	defer func() {
		npcClient.Close()
		select {
		case <-npcDone:
		case <-time.After(3 * time.Second):
		}
	}()

	// Wait for client main + chan to register on server.Bridge
	waitBridgeClientReady(t, cliRecord.Id, 5*time.Second)

	// 1. End-to-End TCP Tunnel with Crypt=true + Compress=true
	tcpTask := &file.Tunnel{
		Id:       201,
		Port:     tcpTunnelPort,
		ServerIp: "127.0.0.1",
		Mode:     "tcp",
		Status:   true,
		Client:   cliRecord,
		Target:   &file.Target{TargetStr: echoAddr},
		Flow:     &file.Flow{},
	}
	if err := db.NewTask(tcpTask); err != nil {
		t.Fatalf("NewTask tcp: %v", err)
	}
	if err := server.AddTask(tcpTask); err != nil {
		t.Fatalf("AddTask tcp: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	tcpConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpTunnelPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp tunnel: %v", err)
	}
	payload := bytes.Repeat([]byte("e2e-nps-rebuild-tcp-crypt-snappy!"), 64)
	if _, err := tcpConn.Write(payload); err != nil {
		t.Fatalf("write tcp tunnel: %v", err)
	}
	got := make([]byte, len(payload))
	_ = tcpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(tcpConn, got); err != nil {
		t.Fatalf("read tcp tunnel echo: %v", err)
	}
	_ = tcpConn.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("TCP tunnel echo mismatch")
	}

	// 2. End-to-End SOCKS5 Proxy with User/Pass Auth
	socksTask := &file.Tunnel{
		Id:       202,
		Port:     socks5Port,
		ServerIp: "127.0.0.1",
		Mode:     "socks5",
		Status:   true,
		Client:   cliRecord,
		Target:   &file.Target{},
		Flow:     &file.Flow{},
	}
	if err := db.NewTask(socksTask); err != nil {
		t.Fatalf("NewTask socks5: %v", err)
	}
	if err := server.AddTask(socksTask); err != nil {
		t.Fatalf("AddTask socks5: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	sc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socks5Port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer sc.Close()
	_ = sc.SetDeadline(time.Now().Add(5 * time.Second))

	// Greeting: SOCKS5, 1 method (user/pass=2)
	_, _ = sc.Write([]byte{5, 1, proxy.UserPassAuth})
	var gResp [2]byte
	if _, err := io.ReadFull(sc, gResp[:]); err != nil || gResp != [2]byte{5, proxy.UserPassAuth} {
		t.Fatalf("socks5 greeting failed: %v (%v)", gResp, err)
	}
	// Auth subnegotiation: ver=1, user="socksuser", pass="sockspass"
	authMsg := append([]byte{1, byte(len("socksuser"))}, []byte("socksuser")...)
	authMsg = append(authMsg, byte(len("sockspass")))
	authMsg = append(authMsg, []byte("sockspass")...)
	_, _ = sc.Write(authMsg)
	var aResp [2]byte
	if _, err := io.ReadFull(sc, aResp[:]); err != nil || aResp != [2]byte{1, 0} {
		t.Fatalf("socks5 auth failed: %v (%v)", aResp, err)
	}
	// CONNECT to echoAddr (IPv4)
	eHost, ePortStr, _ := net.SplitHostPort(echoAddr)
	ePort, _ := strconv.Atoi(ePortStr)
	connReq := []byte{5, 1, 0, 1}
	connReq = append(connReq, net.ParseIP(eHost).To4()...)
	var pBytes [2]byte
	binary.BigEndian.PutUint16(pBytes[:], uint16(ePort))
	connReq = append(connReq, pBytes[:]...)
	_, _ = sc.Write(connReq)
	var cResp [10]byte
	if _, err := io.ReadFull(sc, cResp[:]); err != nil || cResp[1] != 0 {
		t.Fatalf("socks5 connect failed: %v (%v)", cResp, err)
	}
	_, _ = sc.Write([]byte("hello-socks5"))
	sBuf := make([]byte, len("hello-socks5"))
	if _, err := io.ReadFull(sc, sBuf); err != nil || string(sBuf) != "hello-socks5" {
		t.Fatalf("socks5 echo failed: %q (%v)", string(sBuf), err)
	}

	// 3. End-to-End HTTP Reverse Proxy through Bridge -> Mux -> NPC -> Local HTTP Backend
	httpHost := &file.Host{
		Id:     301,
		Host:   "e2e.local.test",
		Scheme: "all",
		Client: cliRecord,
		Target: &file.Target{TargetStr: httpBackendAddr},
		Flow:   &file.Flow{},
	}
	if err := db.NewHost(httpHost); err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	httpTask := &file.Tunnel{
		Id:     203,
		Port:   0,
		Mode:   "httpHostServer",
		Status: true,
	}
	if err := server.AddTask(httpTask); err != nil {
		t.Fatalf("AddTask httpHostServer: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/hello", httpProxyPort), strings.NewReader("world-e2e"))
	req.Host = "e2e.local.test"
	req.SetBasicAuth("socksuser", "sockspass")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("HTTP proxy request failed: %v", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(respBody) != "method=POST path=/hello body=world-e2e" {
		t.Fatalf("unexpected HTTP proxy response: %d %q", resp.StatusCode, string(respBody))
	}
	if resp.Header.Get("X-Backend") != "ok" {
		t.Fatalf("missing backend header X-Backend")
	}
}

func TestEndToEndKCPBridgeAndTCPForwarding(t *testing.T) {
	crypt.InitTls()
	bridgePort := allocFreeUDPPort(t)
	tcpTunnelPort := allocFreePort(t)

	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	_ = os.MkdirAll(confDir, 0755)
	confPath := filepath.Join(confDir, "nps.conf")
	confBody := fmt.Sprintf("appname = nps\nrunmode = pro\nbridge_type = kcp\nbridge_ip = 127.0.0.1\nbridge_port = %d\nweb_port = 0\n", bridgePort)
	if err := os.WriteFile(confPath, []byte(confBody), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}

	db := file.InitDbForTest(tmp)
	connection.InitConnectionService()

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	const vkey = "e2e-kcp-vkey-1"
	cliRecord := &file.Client{
		Id:        111,
		VerifyKey: vkey,
		Status:    true,
		Cnf:       &file.Config{Crypt: true, Compress: true},
		Flow:      &file.Flow{},
	}
	if err := db.NewClient(cliRecord); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cliRecord.Rate.Stop()

	stopBridge := startTestBridge(t, bridgePort, "kcp")
	defer stopBridge()
	time.Sleep(100 * time.Millisecond)

	bridgeAddr := fmt.Sprintf("127.0.0.1:%d", bridgePort)
	npcClient := client.NewRPClient(bridgeAddr, vkey, "kcp", "", nil, 30)
	npcDone := make(chan struct{})
	go func() {
		npcClient.Start()
		close(npcDone)
	}()
	defer func() {
		npcClient.Close()
		select {
		case <-npcDone:
		case <-time.After(3 * time.Second):
		}
	}()

	waitBridgeClientReady(t, cliRecord.Id, 10*time.Second)

	tcpTask := &file.Tunnel{
		Id:       311,
		Port:     tcpTunnelPort,
		ServerIp: "127.0.0.1",
		Mode:     "tcp",
		Status:   true,
		Client:   cliRecord,
		Target:   &file.Target{TargetStr: echoAddr},
		Flow:     &file.Flow{},
	}
	if err := db.NewTask(tcpTask); err != nil {
		t.Fatalf("NewTask: %v", err)
	}
	if err := server.AddTask(tcpTask); err != nil {
		t.Fatalf("AddTask: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpTunnelPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial kcp tcp tunnel: %v", err)
	}
	defer conn.Close()
	payload := []byte("hello-kcp-bridge-e2e-2026!")
	_, _ = conn.Write(payload)
	got := make([]byte, len(payload))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read kcp tunnel echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("kcp echo mismatch: got %q want %q", got, payload)
	}
}

func TestEndToEndUDPAndSecretAndP2PModes(t *testing.T) {
	crypt.InitTls()
	tcpEchoAddr, stopTCPEcho := startTCPEchoServer(t)
	defer stopTCPEcho()
	udpEchoAddr, stopUDPEcho := startUDPEchoServer(t)
	defer stopUDPEcho()

	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	_ = os.MkdirAll(confDir, 0755)
	db := file.InitDbForTest(tmp)

	p2pBasePort, stopP2P := start3P2PServers(t)
	defer stopP2P()

	bridgePort := allocFreePort(t)
	udpTunnelPort := allocFreeUDPPort(t)
	secretLocalPort := allocFreePort(t)
	p2pFallbackPort := allocFreePort(t)
	p2pDirectPort := allocFreePort(t)

	confPath := filepath.Join(confDir, "nps.conf")
	confBody := fmt.Sprintf("appname = nps\nrunmode = pro\nbridge_type = tcp\nbridge_ip = 127.0.0.1\nbridge_port = %d\np2p_ip = 127.0.0.1\np2p_port = %d\nweb_port = 0\n", bridgePort, p2pBasePort)
	if err := os.WriteFile(confPath, []byte(confBody), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}

	connection.InitConnectionService()

	const vkey = "e2e-multi-mode-vk"
	cliRecord := &file.Client{
		Id:        121,
		VerifyKey: vkey,
		Status:    true,
		Cnf:       &file.Config{Crypt: true, Compress: false},
		Flow:      &file.Flow{},
	}
	if err := db.NewClient(cliRecord); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cliRecord.Rate.Stop()

	stopBridge := startTestBridge(t, bridgePort, "tcp")
	defer stopBridge()

	bridgeAddr := fmt.Sprintf("127.0.0.1:%d", bridgePort)
	dl := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) {
		if p, err := net.DialTimeout("tcp", bridgeAddr, 100*time.Millisecond); err == nil {
			_ = p.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	npcClient := client.NewRPClient(bridgeAddr, vkey, "tcp", "", nil, 30)
	npcDone := make(chan struct{})
	go func() {
		npcClient.Start()
		close(npcDone)
	}()
	defer func() {
		npcClient.Close()
		client.CloseLocalServer()
		select {
		case <-npcDone:
		case <-time.After(3 * time.Second):
		}
	}()

	waitBridgeClientReady(t, cliRecord.Id, 5*time.Second)

	// 1. UDP Mode E2E
	udpTask := &file.Tunnel{
		Id:       401,
		Port:     udpTunnelPort,
		ServerIp: "127.0.0.1",
		Mode:     "udp",
		Status:   true,
		Client:   cliRecord,
		Target:   &file.Target{TargetStr: udpEchoAddr},
		Flow:     &file.Flow{},
	}
	if err := db.NewTask(udpTask); err != nil {
		t.Fatalf("NewTask udp: %v", err)
	}
	if err := server.AddTask(udpTask); err != nil {
		t.Fatalf("AddTask udp: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	uc, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", udpTunnelPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp tunnel: %v", err)
	}
	_, _ = uc.Write([]byte("udp-e2e-datagram"))
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	uBuf := make([]byte, 64)
	n, err := uc.Read(uBuf)
	_ = uc.Close()
	if err != nil || string(uBuf[:n]) != "udp-e2e-datagram" {
		t.Fatalf("udp echo mismatch: %q (%v)", string(uBuf[:n]), err)
	}

	// 2. Secret Mode E2E
	secTask := &file.Tunnel{
		Id:       402,
		Mode:     "secret",
		Password: "e2e-secret-mode-pw",
		Status:   true,
		Client:   cliRecord,
		Target:   &file.Target{TargetStr: tcpEchoAddr},
		Flow:     &file.Flow{},
	}
	if err := db.NewTask(secTask); err != nil {
		t.Fatalf("NewTask secret: %v", err)
	}
	_ = server.AddTask(secTask)
	go func() {
		_ = client.StartLocalServer(&config.LocalServer{
			Type:     "secret",
			Ip:       "127.0.0.1",
			Port:     secretLocalPort,
			Password: "e2e-secret-mode-pw",
		}, &config.CommonConfig{
			Server:         bridgeAddr,
			VKey:           vkey,
			Tp:             "tcp",
			DisconnectTime: 30,
		})
	}()
	time.Sleep(150 * time.Millisecond)

	sc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", secretLocalPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial local secret: %v", err)
	}
	_, _ = sc.Write([]byte("secret-mode-payload"))
	_ = sc.SetReadDeadline(time.Now().Add(5 * time.Second))
	sGot := make([]byte, len("secret-mode-payload"))
	if _, err := io.ReadFull(sc, sGot); err != nil || string(sGot) != "secret-mode-payload" {
		_ = sc.Close()
		t.Fatalf("secret mode echo failed: %q (%v)", string(sGot), err)
	}
	_ = sc.Close()

	// 3. P2P Fallback to WORK_SECRET Relay (when P2P UDP tunnel has not penetrated)
	p2pFbTask := &file.Tunnel{
		Id:       403,
		Mode:     "p2p",
		Password: "e2e-p2p-fallback-pw",
		Status:   true,
		Client:   cliRecord,
		Target:   &file.Target{TargetStr: tcpEchoAddr},
		Flow:     &file.Flow{},
	}
	if err := db.NewTask(p2pFbTask); err != nil {
		t.Fatalf("NewTask p2p fallback: %v", err)
	}
	_ = server.AddTask(p2pFbTask)
	// Start as Type="p2p" pointing to an unreachable bridge for P2P monitor? No, immediately dial
	// BEFORE the 1s handleUdpMonitor ticker connects so udpConn == nil -> exercises handleP2PVisitor fallback!
	go func() {
		_ = client.StartLocalServer(&config.LocalServer{
			Type:     "p2p",
			Ip:       "127.0.0.1",
			Port:     p2pFallbackPort,
			Password: "e2e-p2p-fallback-pw",
			Target:   tcpEchoAddr,
		}, &config.CommonConfig{
			Server:         bridgeAddr,
			VKey:           vkey,
			Tp:             "tcp",
			DisconnectTime: 30,
			Client:         &file.Client{Cnf: &file.Config{}},
		})
	}()
	var pfc net.Conn
	for i := 0; i < 20; i++ {
		pfc, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p2pFallbackPort), 500*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial local p2p fallback: %v", err)
	}
	_, _ = pfc.Write([]byte("p2p-fallback-relay"))
	_ = pfc.SetReadDeadline(time.Now().Add(5 * time.Second))
	pfGot := make([]byte, len("p2p-fallback-relay"))
	if _, err := io.ReadFull(pfc, pfGot); err != nil || string(pfGot) != "p2p-fallback-relay" {
		_ = pfc.Close()
		t.Fatalf("p2p fallback echo failed: %q (%v)", string(pfGot), err)
	}
	_ = pfc.Close()
	if client.IsP2PConnected(p2pFallbackPort) {
		t.Fatal("expected fallback p2p port not to have active direct P2P UDP tunnel")
	}
	client.CloseLocalServer()

	// 4. Direct P2P UDP Hole-Punching E2E (via P2PServer + KCP muxSession)
	p2pDirTask := &file.Tunnel{
		Id:       404,
		Mode:     "p2p",
		Password: "e2e-p2p-direct-pw",
		Status:   true,
		Client:   cliRecord,
		Target:   &file.Target{TargetStr: tcpEchoAddr},
		Flow:     &file.Flow{},
	}
	if err := db.NewTask(p2pDirTask); err != nil {
		t.Fatalf("NewTask p2p direct: %v", err)
	}
	_ = server.AddTask(p2pDirTask)
	go func() {
		_ = client.StartLocalServer(&config.LocalServer{
			Type:     "p2p",
			Ip:       "127.0.0.1",
			Port:     p2pDirectPort,
			Password: "e2e-p2p-direct-pw",
			Target:   tcpEchoAddr,
		}, &config.CommonConfig{
			Server:         bridgeAddr,
			VKey:           vkey,
			Tp:             "tcp",
			DisconnectTime: 30,
			Client:         &file.Client{Cnf: &file.Config{}},
		})
	}()
	// Wait deterministically for handleUdpMonitor + P2P handshake to establish KCP mux
	p2pDL := time.Now().Add(10 * time.Second)
	for time.Now().Before(p2pDL) {
		if client.IsP2PConnected(p2pDirectPort) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !client.IsP2PConnected(p2pDirectPort) {
		t.Fatal("direct P2P KCP mux did not connect in time")
	}
	dc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p2pDirectPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial local p2p direct: %v", err)
	}
	_, _ = dc.Write([]byte("p2p-direct-kcp"))
	_ = dc.SetReadDeadline(time.Now().Add(5 * time.Second))
	dGot := make([]byte, len("p2p-direct-kcp"))
	if _, err := io.ReadFull(dc, dGot); err != nil || string(dGot) != "p2p-direct-kcp" {
		_ = dc.Close()
		t.Fatalf("p2p direct echo failed: %q (%v)", string(dGot), err)
	}
	_ = dc.Close()
}

func TestEndToEndFileMode(t *testing.T) {
	crypt.InitTls()
	bridgePort := allocFreePort(t)
	fileServerPort := allocFreePort(t)

	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	serveDir := filepath.Join(tmp, "serve")
	_ = os.MkdirAll(confDir, 0755)
	_ = os.MkdirAll(serveDir, 0755)
	if err := os.WriteFile(filepath.Join(serveDir, "hello.txt"), []byte("nps-e2e-file-payload"), 0644); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}

	npsConfPath := filepath.Join(confDir, "nps.conf")
	npsConfBody := fmt.Sprintf("appname = nps\nrunmode = pro\nbridge_type = tcp\nbridge_ip = 127.0.0.1\nbridge_port = %d\nweb_port = 0\n", bridgePort)
	if err := os.WriteFile(npsConfPath, []byte(npsConfBody), 0600); err != nil {
		t.Fatalf("write nps.conf: %v", err)
	}
	if err := beego.LoadAppConfig("ini", npsConfPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}

	db := file.InitDbForTest(tmp)
	connection.InitConnectionService()

	const vkey = "e2e-file-vkey-1"
	cliRecord := &file.Client{
		Id:              131,
		VerifyKey:       vkey,
		Status:          true,
		ConfigConnAllow: true,
		Cnf:             &file.Config{},
		Flow:            &file.Flow{},
	}
	if err := db.NewClient(cliRecord); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cliRecord.Rate.Stop()

	stopBridge := startTestBridge(t, bridgePort, "tcp")
	defer stopBridge()

	bridgeAddr := fmt.Sprintf("127.0.0.1:%d", bridgePort)
	dl := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) {
		if p, err := net.DialTimeout("tcp", bridgeAddr, 100*time.Millisecond); err == nil {
			_ = p.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	npcConfPath := filepath.Join(tmp, "npc.conf")
	npcConf := fmt.Sprintf("[common]\nserver_addr=%s\nconn_type=tcp\nvkey=%s\nauto_reconnection=false\n\n[files]\nmode=file\nserver_port=%d\nlocal_path=%s\nstrip_pre=/files/\n",
		bridgeAddr, vkey, fileServerPort, serveDir)
	if err := os.WriteFile(npcConfPath, []byte(npcConf), 0600); err != nil {
		t.Fatalf("write npc.conf: %v", err)
	}

	npcDone := make(chan struct{})
	go func() {
		client.StartFromFile(npcConfPath)
		close(npcDone)
	}()
	defer func() {
		stopBridge()
		client.CloseLocalServer()
		select {
		case <-npcDone:
		case <-time.After(3 * time.Second):
		}
	}()

	var resp *http.Response
	var err error
	httpCli := &http.Client{Timeout: 2 * time.Second}
	urlStr := fmt.Sprintf("http://127.0.0.1:%d/files/hello.txt", fileServerPort)
	for i := 0; i < 40; i++ {
		resp, err = httpCli.Get(urlStr)
		if err == nil && resp.StatusCode == http.StatusOK {
			break
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("GET file server failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "nps-e2e-file-payload" {
		t.Fatalf("unexpected file mode response %d: %q", resp.StatusCode, string(body))
	}
}

func TestEndToEndHTTPSProxySNIPassthroughAndTLSTermination(t *testing.T) {
	runCase := func(t *testing.T, justProxy bool) {
		crypt.InitTls()
		bridgePort := allocFreePort(t)
		httpsProxyPort := allocFreePort(t)

		tmp := t.TempDir()
		confDir := filepath.Join(tmp, "conf")
		_ = os.MkdirAll(confDir, 0755)
		certPath := filepath.Join(confDir, "site.pem")
		keyPath := filepath.Join(confDir, "site.key")
		if _, _, err := crypt.EnsureWebTLSCert(certPath, keyPath, []string{"sni-pass.local", "term.local"}); err != nil {
			t.Fatalf("EnsureWebTLSCert: %v", err)
		}

		confPath := filepath.Join(confDir, "nps.conf")
		confBody := fmt.Sprintf(
			"appname = nps\nrunmode = pro\nbridge_type = tcp\nbridge_ip = 127.0.0.1\nbridge_port = %d\nhttp_proxy_ip = 127.0.0.1\nhttp_proxy_port = 0\nhttps_proxy_port = %d\nhttps_just_proxy = %t\nweb_port = 0\n",
			bridgePort, httpsProxyPort, justProxy,
		)
		if err := os.WriteFile(confPath, []byte(confBody), 0600); err != nil {
			t.Fatalf("write conf: %v", err)
		}
		if err := beego.LoadAppConfig("ini", confPath); err != nil {
			t.Fatalf("LoadAppConfig: %v", err)
		}

		db := file.InitDbForTest(tmp)
		connection.InitConnectionService()

		var backendAddr string
		if justProxy {
			tlsBackend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("sni-passthrough-ok"))
			}))
			defer tlsBackend.Close()
			backendAddr = strings.TrimPrefix(tlsBackend.URL, "https://")
		} else {
			plainBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("tls-termination-ok:" + r.Header.Get("X-Forwarded-Proto")))
			}))
			defer plainBackend.Close()
			backendAddr = strings.TrimPrefix(plainBackend.URL, "http://")
		}

		const vkey = "e2e-https-vkey"
		cliRecord := &file.Client{
			Id:        141,
			VerifyKey: vkey,
			Status:    true,
			Cnf:       &file.Config{Crypt: true, Compress: false},
			Flow:      &file.Flow{},
		}
		if err := db.NewClient(cliRecord); err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer cliRecord.Rate.Stop()

		stopBridge := startTestBridge(t, bridgePort, "tcp")
		defer stopBridge()

		bridgeAddr := fmt.Sprintf("127.0.0.1:%d", bridgePort)
		dl := time.Now().Add(3 * time.Second)
		for time.Now().Before(dl) {
			if p, err := net.DialTimeout("tcp", bridgeAddr, 100*time.Millisecond); err == nil {
				_ = p.Close()
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		npcClient := client.NewRPClient(bridgeAddr, vkey, "tcp", "", nil, 30)
		npcDone := make(chan struct{})
		go func() {
			npcClient.Start()
			close(npcDone)
		}()
		defer func() {
			npcClient.Close()
			select {
			case <-npcDone:
			case <-time.After(3 * time.Second):
			}
		}()

		waitBridgeClientReady(t, cliRecord.Id, 5*time.Second)

		hostName := "sni-pass.local"
		expected := "sni-passthrough-ok"
		hostCert := ""
		hostKey := ""
		if !justProxy {
			hostName = "term.local"
			expected = "tls-termination-ok:"
			hostCert = certPath
			hostKey = keyPath
		}
		_ = db.NewHost(&file.Host{
			Id:           410,
			Host:         hostName,
			Scheme:       "https",
			Client:       cliRecord,
			Target:       &file.Target{TargetStr: backendAddr},
			CertFilePath: hostCert,
			KeyFilePath:  hostKey,
			Flow:         &file.Flow{},
		})
		if err := server.AddTask(&file.Tunnel{
			Id:     411,
			Port:   0,
			Mode:   "httpHostServer",
			Status: true,
		}); err != nil {
			t.Fatalf("AddTask httpHostServer: %v", err)
		}
		time.Sleep(150 * time.Millisecond)

		httpCli := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					ServerName:         hostName,
					InsecureSkipVerify: true,
				},
			},
		}
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/check", httpsProxyPort), nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = hostName
		resp, err := httpCli.Do(req)
		if err != nil {
			t.Fatalf("HTTPS request failed (justProxy=%t): %v", justProxy, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), expected) {
			t.Fatalf("unexpected HTTPS response (justProxy=%t): %d %q", justProxy, resp.StatusCode, string(body))
		}
	}

	t.Run("SNIPassthrough", func(t *testing.T) { runCase(t, true) })
	t.Run("TLSTermination", func(t *testing.T) { runCase(t, false) })
}

func TestEndToEndBridgeTLSAndCryptSecretAndP2P(t *testing.T) {
	crypt.InitTls()
	fp := crypt.GetServerCertFingerprint()
	if err := crypt.InitClientTlsFingerprint(fp); err != nil {
		t.Fatalf("InitClientTlsFingerprint: %v", err)
	}
	defer func() { _ = crypt.InitClientTls("", "") }()

	tcpEchoAddr, stopTCPEcho := startTCPEchoServer(t)
	defer stopTCPEcho()

	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	_ = os.MkdirAll(confDir, 0755)
	db := file.InitDbForTest(tmp)

	p2pBasePort, stopP2P := start3P2PServers(t)
	defer stopP2P()

	bridgePort := allocFreePort(t)
	secretLocalPort := allocFreePort(t)
	p2pDirectPort := allocFreePort(t)

	confPath := filepath.Join(confDir, "nps.conf")
	confBody := fmt.Sprintf("appname = nps\nrunmode = pro\nbridge_type = tcp\nbridge_ip = 127.0.0.1\nbridge_port = %d\nbridge_tls = true\nallow_legacy_vkey_auth = false\np2p_ip = 127.0.0.1\np2p_port = %d\nweb_port = 0\n", bridgePort, p2pBasePort)
	if err := os.WriteFile(confPath, []byte(confBody), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}

	connection.InitConnectionService()

	const vkey = "e2e-btls-crypt-vkey"
	cliRecord := &file.Client{
		Id:        151,
		VerifyKey: vkey,
		Status:    true,
		Cnf:       &file.Config{Crypt: true, Compress: false},
		Flow:      &file.Flow{},
	}
	if err := db.NewClient(cliRecord); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cliRecord.Rate.Stop()

	client.SetBridgeTLS(true)
	defer client.SetBridgeTLS(false)

	stopBridge := startTestBridge(t, bridgePort, "tcp")
	defer stopBridge()

	bridgeAddr := fmt.Sprintf("127.0.0.1:%d", bridgePort)
	npcClient := client.NewRPClient(bridgeAddr, vkey, "tcp", "", nil, 30)
	npcDone := make(chan struct{})
	go func() {
		npcClient.Start()
		close(npcDone)
	}()
	defer func() {
		npcClient.Close()
		client.CloseLocalServer()
		select {
		case <-npcDone:
		case <-time.After(3 * time.Second):
		}
	}()
	waitBridgeClientReady(t, cliRecord.Id, 5*time.Second)

	// 1. Secret mode with crypt=true over BridgeTLS
	secTask := &file.Tunnel{
		Id:       501,
		Mode:     "secret",
		Password: "e2e-crypt-secret-pw",
		Status:   true,
		Client:   cliRecord,
		Target:   &file.Target{TargetStr: tcpEchoAddr},
		Flow:     &file.Flow{},
	}
	_ = db.NewTask(secTask)
	_ = server.AddTask(secTask)
	go func() {
		_ = client.StartLocalServer(&config.LocalServer{
			Type:     "secret",
			Ip:       "127.0.0.1",
			Port:     secretLocalPort,
			Password: "e2e-crypt-secret-pw",
		}, &config.CommonConfig{
			Server:         bridgeAddr,
			VKey:           vkey,
			Tp:             "tcp",
			DisconnectTime: 30,
			Client:         &file.Client{Cnf: &file.Config{Crypt: true}},
		})
	}()
	time.Sleep(150 * time.Millisecond)

	sc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", secretLocalPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial crypt secret: %v", err)
	}
	_, _ = sc.Write([]byte("encrypted-secret-e2e"))
	_ = sc.SetReadDeadline(time.Now().Add(5 * time.Second))
	sGot := make([]byte, len("encrypted-secret-e2e"))
	if _, err := io.ReadFull(sc, sGot); err != nil || string(sGot) != "encrypted-secret-e2e" {
		_ = sc.Close()
		t.Fatalf("crypt secret echo failed: %q (%v)", string(sGot), err)
	}
	_ = sc.Close()

	// 2. Direct P2P with KCP AES encryption + authenticated UDP hole-punching
	p2pTask := &file.Tunnel{
		Id:       502,
		Mode:     "p2p",
		Password: "e2e-crypt-p2p-pw",
		Status:   true,
		Client:   cliRecord,
		Target:   &file.Target{TargetStr: tcpEchoAddr},
		Flow:     &file.Flow{},
	}
	_ = db.NewTask(p2pTask)
	_ = server.AddTask(p2pTask)
	go func() {
		_ = client.StartLocalServer(&config.LocalServer{
			Type:     "p2p",
			Ip:       "127.0.0.1",
			Port:     p2pDirectPort,
			Password: "e2e-crypt-p2p-pw",
			Target:   tcpEchoAddr,
		}, &config.CommonConfig{
			Server:         bridgeAddr,
			VKey:           vkey,
			Tp:             "tcp",
			DisconnectTime: 30,
			Client:         &file.Client{Cnf: &file.Config{Crypt: true}},
		})
	}()
	p2pDL := time.Now().Add(10 * time.Second)
	for time.Now().Before(p2pDL) {
		if client.IsP2PConnected(p2pDirectPort) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !client.IsP2PConnected(p2pDirectPort) {
		t.Fatal("encrypted P2P KCP mux did not connect in time")
	}
	dc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p2pDirectPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial crypt p2p: %v", err)
	}
	_, _ = dc.Write([]byte("encrypted-p2p-kcp-e2e"))
	_ = dc.SetReadDeadline(time.Now().Add(5 * time.Second))
	dGot := make([]byte, len("encrypted-p2p-kcp-e2e"))
	if _, err := io.ReadFull(dc, dGot); err != nil || string(dGot) != "encrypted-p2p-kcp-e2e" {
		_ = dc.Close()
		t.Fatalf("crypt p2p echo failed: %q (%v)", string(dGot), err)
	}
	_ = dc.Close()
}
