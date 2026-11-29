package bridge

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	beego "github.com/beego/beego/v2/server/web"
)

func setupBridgeTest(t *testing.T, confBody string) *Bridge {
	t.Helper()
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	confPath := filepath.Join(confDir, "nps.conf")
	if err := os.WriteFile(confPath, []byte(confBody), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}
	file.InitDbForTest(tmp)
	var runList sync.Map
	return NewTunnel(0, "tcp", false, &runList, 60)
}

func TestConfigModeStripsLocalProxyAndCertPathsAndHashesPassword(t *testing.T) {
	b := setupBridgeTest(t, `
appname = nps
runmode = dev
web_username = admin
allow_local_proxy = false
allow_multi_ip = false
`)

	pubClient := &file.Client{
		Id:              1,
		VerifyKey:       "pubvkey123456789",
		Status:          true,
		NoStore:         true,
		NoDisplay:       true,
		ConfigConnAllow: true,
		Cnf:             &file.Config{},
		Flow:            &file.Flow{},
	}
	if err := file.GetDb().NewClient(pubClient); err != nil {
		t.Fatalf("NewClient pub: %v", err)
	}
	defer pubClient.Rate.Stop()

	serverSide, clientSide := net.Pipe()
	defer serverSide.Close()
	defer clientSide.Close()

	// Drain OpenTask asynchronously so NEW_TASK does not block
	openedCh := make(chan *file.Tunnel, 4)
	go func() {
		for tun := range b.OpenTask {
			openedCh <- tun
		}
	}()

	done := make(chan struct{})
	go func() {
		b.getConfig(conn.NewConn(serverSide), true, pubClient)
		close(done)
	}()

	cliConn := conn.NewConn(clientSide)

	// 1. Send NEW_CONF with plaintext WebPassword
	reqClient := &file.Client{
		WebUserName: "configuser",
		WebPassword: "plainConfigPassword",
		Cnf:         &file.Config{},
		Flow:        &file.Flow{},
	}
	if _, err := cliConn.SendInfo(reqClient, common.NEW_CONF); err != nil {
		t.Fatalf("SendInfo NEW_CONF: %v", err)
	}
	if !cliConn.GetAddStatus() {
		t.Fatal("expected NEW_CONF to succeed")
	}
	vkeyBytes, err := cliConn.GetShortContent(16)
	if err != nil {
		t.Fatalf("read vkey: %v", err)
	}

	// Verify created client's password is bcrypt hashed, not plaintext
	cid, err := file.GetDb().GetClientIdByVkey(crypt.Md5(string(vkeyBytes)))
	if err != nil {
		t.Fatalf("GetClientIdByVkey: %v", err)
	}
	createdClient, err := file.GetDb().GetClient(cid)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	defer createdClient.Rate.Stop()
	if createdClient.WebPassword == "plainConfigPassword" || !crypt.CheckPassword(createdClient.WebPassword, "plainConfigPassword") {
		t.Fatalf("expected bcrypt-hashed WebPassword, got %q", createdClient.WebPassword)
	}

	// 2. Send NEW_HOST attempting SSRF (LocalProxy=true) and arbitrary server file read (CertFilePath/KeyFilePath)
	reqHost := &file.Host{
		Host:         "ssrf.example.com",
		Scheme:       "all",
		CertFilePath: "/etc/passwd",
		KeyFilePath:  "/etc/shadow",
		Target:       &file.Target{TargetStr: "169.254.169.254:80", LocalProxy: true},
	}
	if _, err := cliConn.SendInfo(reqHost, common.NEW_HOST); err != nil {
		t.Fatalf("SendInfo NEW_HOST: %v", err)
	}
	if !cliConn.GetAddStatus() {
		t.Fatal("expected NEW_HOST to succeed after sanitization")
	}
	hosts, _ := file.GetDb().GetHost(0, 10, cid, "")
	if len(hosts) != 1 {
		t.Fatalf("expected 1 host, got %d", len(hosts))
	}
	if hosts[0].Target.LocalProxy {
		t.Fatal("expected LocalProxy to be stripped when allow_local_proxy=false")
	}
	if hosts[0].CertFilePath != "" || hosts[0].KeyFilePath != "" {
		t.Fatalf("expected cert/key paths to be stripped, got cert=%q key=%q", hosts[0].CertFilePath, hosts[0].KeyFilePath)
	}

	// 3. Send NEW_TASK attempting SSRF (LocalProxy=true) and custom ServerIp when allow_multi_ip=false
	reqTask := &file.Tunnel{
		Mode:     "secret",
		Password: "secret-ssrf-test-key",
		ServerIp: "10.0.0.1",
		Target:   &file.Target{TargetStr: "127.0.0.1:22", LocalProxy: true},
	}
	if _, err := cliConn.SendInfo(reqTask, common.NEW_TASK); err != nil {
		t.Fatalf("SendInfo NEW_TASK: %v", err)
	}
	if !cliConn.GetAddStatus() {
		t.Fatal("expected NEW_TASK to succeed after sanitization")
	}
	opened := <-openedCh
	if opened.Target.LocalProxy {
		t.Fatal("expected tunnel LocalProxy to be stripped when allow_local_proxy=false")
	}
	if opened.ServerIp != "" {
		t.Fatalf("expected ServerIp to be stripped when allow_multi_ip=false, got %q", opened.ServerIp)
	}

	_ = clientSide.Close()
	<-done
}

func TestBridgeAuthRateLimit(t *testing.T) {
	b := setupBridgeTest(t, "appname = nps\nrunmode = dev\n")
	peer := "203.0.113.5:55555"
	for i := 0; i < bridgeMaxAuthFails; i++ {
		if b.isBridgeIPBlocked(peer) {
			t.Fatalf("blocked prematurely at attempt %d", i)
		}
		b.recordBridgeAuthFail(peer)
	}
	if !b.isBridgeIPBlocked(peer) {
		t.Fatal("expected IP to be blocked after reaching bridgeMaxAuthFails")
	}
	b.clearBridgeAuthFail(peer)
	if b.isBridgeIPBlocked(peer) {
		t.Fatal("expected IP to be unblocked after clearBridgeAuthFail")
	}
}

func TestConfigModeRejectsInternalModesAndPublicWildcards(t *testing.T) {
	b := setupBridgeTest(t, "appname = nps\nrunmode = dev\n")
	pubClient := &file.Client{
		Id:              1,
		VerifyKey:       "pubvkey-mode-001",
		Status:          true,
		NoStore:         true,
		NoDisplay:       true,
		ConfigConnAllow: true,
		Cnf:             &file.Config{},
		Flow:            &file.Flow{},
	}
	if err := file.GetDb().NewClient(pubClient); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer pubClient.Rate.Stop()

	// 1. Reject Mode="webServer" via NEW_TASK
	s1, c1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		b.getConfig(conn.NewConn(s1), false, pubClient)
		close(done1)
	}()
	cc1 := conn.NewConn(c1)
	_, _ = cc1.SendInfo(&file.Tunnel{Mode: "webServer", Ports: "21234", Target: &file.Target{TargetStr: "127.0.0.1:80"}}, common.NEW_TASK)
	if cc1.GetAddStatus() {
		t.Fatal("expected NEW_TASK with internal mode 'webServer' to be rejected")
	}
	_ = c1.Close()
	<-done1

	// 2. Reject wildcard host from public_vkey (isPub=true) client
	s2, c2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		b.getConfig(conn.NewConn(s2), true, pubClient)
		close(done2)
	}()
	cc2 := conn.NewConn(c2)
	_, _ = cc2.SendInfo(&file.Host{Host: "*.victim.example.com", Scheme: "all", Target: &file.Target{TargetStr: "127.0.0.1:80"}}, common.NEW_HOST)
	if cc2.GetAddStatus() {
		t.Fatal("expected wildcard NEW_HOST from public_vkey client to be rejected")
	}
	_ = c2.Close()
	<-done2
}
