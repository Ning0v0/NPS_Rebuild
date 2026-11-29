package server_test

import (
	"bytes"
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
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/Ning0v0/NPS_Rebuild/server/proxy"
	beego "github.com/beego/beego/v2/server/web"
)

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
	server.Bridge = bridge.NewTunnel(bridgePort, "tcp", false, &server.RunList, 30)
	go func() {
		_ = server.Bridge.StartTunnel()
	}()
	go server.DealBridgeTask()
	defer server.Shutdown()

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
	readyDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(readyDeadline) {
		if _, ok := server.Bridge.Client.Load(cliRecord.Id); ok {
			time.Sleep(150 * time.Millisecond)
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, ok := server.Bridge.Client.Load(cliRecord.Id); !ok {
		t.Fatal("npc client did not connect to bridge in time")
	}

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
