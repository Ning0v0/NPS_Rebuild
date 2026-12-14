package bridge

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/client"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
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

func TestConfigModeMultiPortSocks5NoPanicAndTenantStatusIsolation(t *testing.T) {
	b := setupBridgeTest(t, "appname = nps\nrunmode = dev\n")

	c1 := &file.Client{
		Id:              10,
		VerifyKey:       "vkey-tenant-one-10",
		Status:          true,
		ConfigConnAllow: true,
		Cnf:             &file.Config{},
		Flow:            &file.Flow{},
	}
	c2 := &file.Client{
		Id:              20,
		VerifyKey:       "vkey-tenant-two-20",
		Status:          true,
		ConfigConnAllow: true,
		Cnf:             &file.Config{},
		Flow:            &file.Flow{},
	}
	_ = file.GetDb().NewClient(c1)
	_ = file.GetDb().NewClient(c2)
	defer c1.Rate.Stop()
	defer c2.Rate.Stop()
	_ = file.GetDb().NewHost(&file.Host{Id: 20, Host: "secret.tenant2.test", Remark: "SECRET_REMARK_T2", Client: c2, Target: &file.Target{}})

	// Keep c1 live in Bridge.Client so we can also confirm failed config reload doesn't disconnect persistent c1
	b.Client.Store(c1.Id, NewClient(nil, nil, nil, "0.27.11"))

	// Allocate two guaranteed-free TCP ports so TestServerPort passes
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 1: %v", err)
	}
	l2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = l1.Close()
		t.Fatalf("listen 2: %v", err)
	}
	p1 := l1.Addr().(*net.TCPAddr).Port
	p2 := l2.Addr().(*net.TCPAddr).Port
	_ = l1.Close()
	_ = l2.Close()

	// 1. Multi-port socks5 with empty TargetStr used to panic with index out of range!
	srvPipe, cliPipe := net.Pipe()
	done := make(chan struct{})
	go func() {
		b.getConfig(conn.NewConn(srvPipe), false, c1)
		close(done)
	}()
	cc := conn.NewConn(cliPipe)
	_, _ = cc.SendInfo(&file.Tunnel{
		Mode:   "socks5",
		Ports:  strconv.Itoa(p1) + "," + strconv.Itoa(p2),
		Target: &file.Target{TargetStr: ""},
	}, common.NEW_TASK)
	if !cc.GetAddStatus() || !cc.GetAddStatus() {
		t.Fatal("expected multi-port socks5 with empty target to succeed without panic")
	}
	_ = cliPipe.Close()
	<-done

	// 2. Non-pub tenant c1 requesting WORK_STATUS with c2's md5(vkey) must NOT receive c2's remarks
	sStatus, cStatus := net.Pipe()
	doneStatus := make(chan struct{})
	go func() {
		b.getConfig(conn.NewConn(sStatus), false, c1)
		close(doneStatus)
	}()
	_, _ = cStatus.Write([]byte(common.WORK_STATUS))
	_, _ = cStatus.Write([]byte(crypt.Md5(c2.VerifyKey)))
	buf := make([]byte, 64)
	_ = cStatus.SetReadDeadline(time.Now().Add(time.Second))
	n, _ := cStatus.Read(buf)
	if n > 0 {
		t.Fatalf("cross-tenant WORK_STATUS leaked %d bytes: %q", n, string(buf[:n]))
	}
	_ = cStatus.Close()
	<-doneStatus

	// 3. Failed NEW_TASK on occupied port must NOT leave ghost task or disconnect persistent c1
	busy, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen busy: %v", err)
	}
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port
	beforeTasks := common.GeSynctMapLen(&file.GetDb().JsonDb.Tasks)

	sBusy, cBusy := net.Pipe()
	doneBusy := make(chan struct{})
	go func() {
		b.getConfig(conn.NewConn(sBusy), false, c1)
		close(doneBusy)
	}()
	ccBusy := conn.NewConn(cBusy)
	_, _ = ccBusy.SendInfo(&file.Tunnel{Mode: "tcp", Ports: strconv.Itoa(busyPort), Target: &file.Target{TargetStr: "127.0.0.1:80"}}, common.NEW_TASK)
	if ccBusy.GetAddStatus() {
		t.Fatal("expected occupied port NEW_TASK to fail")
	}
	_ = cBusy.Close()
	<-doneBusy
	if afterTasks := common.GeSynctMapLen(&file.GetDb().JsonDb.Tasks); afterTasks != beforeTasks {
		t.Fatalf("failed NEW_TASK left ghost task in DB: before=%d after=%d", beforeTasks, afterTasks)
	}
	if _, stillConnected := b.Client.Load(c1.Id); !stillConnected {
		t.Fatal("failed config reload must not disconnect persistent non-pub client")
	}

	// 4. WORK_REGISTER bounds hours and closes connection
	sReg, cReg := net.Pipe()
	doneReg := make(chan struct{})
	go func() {
		b.register(conn.NewConn(sReg))
		close(doneReg)
	}()
	_ = binary.Write(cReg, binary.LittleEndian, int32(99999999))
	<-doneReg
	_ = cReg.Close()
	if expVal, ok := b.Register.Load(common.GetIpByAddr(sReg.RemoteAddr().String())); ok {
		if time.Until(expVal.(time.Time)) > time.Duration(maxRegisterHours+1)*time.Hour {
			t.Fatalf("register hour was not clamped to maxRegisterHours: %v", expVal)
		}
	}
}

func TestConfigModeNewConfCannotOverwriteClientIdOrNilCnfPanic(t *testing.T) {
	b := setupBridgeTest(t, "appname = nps\nrunmode = dev\n")

	victim := &file.Client{
		Id:        1,
		VerifyKey: "victim-original-vkey",
		Status:    true,
		Remark:    "victim",
		Cnf:       &file.Config{Crypt: true},
		Flow:      &file.Flow{},
	}
	if err := file.GetDb().NewClient(victim); err != nil {
		t.Fatalf("NewClient victim: %v", err)
	}
	defer func() { _ = file.GetDb().DelClient(victim.Id) }()

	// Attacker connects as public client (isPub=true) and tries to overwrite Id=1, inject custom VerifyKey, and omit Cnf
	sPipe, cPipe := net.Pipe()
	done := make(chan struct{})
	go func() {
		b.getConfig(conn.NewConn(sPipe), true, nil)
		close(done)
	}()

	// Send raw NEW_CONF JSON with attacker-supplied Id=1, VerifyKey="evil", and no Cnf
	rawJSON := []byte(`{"Id":1,"VerifyKey":"evilkey","Remark":"hijacked","RateLimit":-10,"MaxConn":-5}`)
	_, _ = cPipe.Write([]byte(common.NEW_CONF))
	lenBytes, _ := conn.GetLenBytes(rawJSON)
	_, _ = cPipe.Write(lenBytes)

	cc := conn.NewConn(cPipe)
	if !cc.GetAddStatus() {
		t.Fatal("expected NEW_CONF to create a new isolated client")
	}
	newVkey, err := cc.GetShortContent(16)
	if err != nil {
		t.Fatalf("read assigned 16-byte vkey: %v", err)
	}
	_ = cPipe.Close()
	<-done

	if string(newVkey) == "evilkey" || string(newVkey) == "victim-original-vkey" {
		t.Fatalf("server accepted attacker-supplied VerifyKey %q", string(newVkey))
	}
	stillVictim, err := file.GetDb().GetClient(1)
	if err != nil || stillVictim.VerifyKey != "victim-original-vkey" || stillVictim.Remark != "victim" {
		t.Fatalf("victim client Id=1 was overwritten: %+v (%v)", stillVictim, err)
	}
	createdID, err := file.GetDb().GetIdByVerifyKey(crypt.Md5(string(newVkey)), "127.0.0.1:1234")
	if err != nil || createdID == 1 {
		t.Fatalf("expected fresh isolated client ID != 1, got %d (%v)", createdID, err)
	}
	createdCli, _ := file.GetDb().GetClient(createdID)
	defer func() { _ = file.GetDb().DelClient(createdID) }()
	if createdCli.Cnf == nil || createdCli.RateLimit != 0 || createdCli.MaxConn != 0 {
		t.Fatalf("expected non-nil Cnf and clamped quotas on created client: %+v", createdCli)
	}

	// Verify Target health check helper under concurrent GetRandomTarget has no race and does exact line matching
	tun := &file.Tunnel{
		Id:     77,
		Mode:   "tcp",
		Client: victim,
		Target: &file.Target{TargetStr: "127.0.0.1:80\n127.0.0.1:8080"},
		Flow:   &file.Flow{},
	}
	_ = file.GetDb().NewTask(tun)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			tun.Lock()
			tun.HealthRemoveArr, _ = tun.Target.RemoveHealthTarget("127.0.0.1:80", tun.HealthRemoveArr)
			tun.HealthRemoveArr, _ = tun.Target.RestoreHealthTarget("127.0.0.1:80", tun.HealthRemoveArr)
			tun.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, _ = tun.Target.GetRandomTarget()
		}
	}()
	wg.Wait()
	if tun.Target.HasTarget("127.0.0.1:8") {
		t.Fatal("HasTarget matched partial prefix 127.0.0.1:8 instead of exact target line")
	}
}

func TestBridgeRejectsPubClientDataChannelsAndUnknownFlagsCloseConn(t *testing.T) {
	b := setupBridgeTest(t, "appname = nps\nrunmode = dev\n")
	pub := &file.Client{Id: 1, VerifyKey: "pubvkey-only", Status: true, NoStore: true, NoDisplay: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = file.GetDb().NewClient(pub)
	defer func() { _ = file.GetDb().DelClient(pub.Id) }()

	// 1. Public vkey client must be rejected on WORK_CHAN and WORK_FILE
	for _, flag := range []string{common.WORK_CHAN, common.WORK_FILE} {
		s, c := net.Pipe()
		b.typeDeal(flag, conn.NewConn(s), pub.Id, "0.27.13")
		buf := make([]byte, 1)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(buf); err == nil {
			_ = c.Close()
			t.Fatalf("expected public client to be closed immediately on %s", flag)
		}
		_ = c.Close()
	}

	// 2. Unknown flag in typeDeal must close connection instead of leaking FD
	s2, c2 := net.Pipe()
	b.typeDeal("BAD!", conn.NewConn(s2), pub.Id, "0.27.13")
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		_ = c2.Close()
		t.Fatal("expected unknown typeDeal flag to close connection")
	}
	_ = c2.Close()

	// 3. Invalid WORK_SECRET password guesses must trigger bridge auth failure throttling
	for i := 0; i < bridgeMaxAuthFails; i++ {
		sSec, cSec := net.Pipe()
		go func() {
			_, _ = cSec.Write([]byte(crypt.Md5("wrong-secret-guess")))
		}()
		b.typeDeal(common.WORK_SECRET, conn.NewConn(sSec), pub.Id, "0.27.15")
		_ = cSec.Close()
	}
	if !b.isBridgeIPBlocked("pipe:0") {
		t.Fatal("expected repeated invalid WORK_SECRET attempts to throttle source IP")
	}

	// 4. Valid vKey authentication in cliProcess must NOT reset secret/p2p brute-force counter (H1)
	b.clearBridgeAuthFail("pipe:0") // vkey limiter clear does NOT clear secret limiter
	if !b.isBridgeIPBlocked("pipe:0") {
		t.Fatal("CRITICAL: valid vKey clearBridgeAuthFail reset secret/p2p brute-force throttling!")
	}
	sCli, cCli := net.Pipe()
	doneCli := make(chan struct{})
	go func() {
		b.cliProcess(conn.NewConn(sCli))
		close(doneCli)
	}()
	// Even before reading header, cliProcess must block throttled IP immediately
	_ = cCli.SetReadDeadline(time.Now().Add(time.Second))
	flagBuf := make([]byte, 4)
	if _, err := io.ReadFull(cCli, flagBuf); err != nil || string(flagBuf) != common.VERIFY_EER {
		t.Fatalf("expected immediate VERIFY_EER for IP throttled by secret failures, got %q (%v)", string(flagBuf), err)
	}
	_ = cCli.Close()
	<-doneCli
}

func TestBridgeReconnectSignalRaceP2PThrottleAndSecretConfigPorts(t *testing.T) {
	b := setupBridgeTest(t, "appname = nps\nrunmode = dev\n")
	c1 := &file.Client{Id: 10, VerifyKey: "vkey-reconn-10", Status: true, ConfigConnAllow: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	if err := file.GetDb().NewClient(c1); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = file.GetDb().DelClient(c1.Id) }()

	// 1. Old GetHealthFromClient exiting during WORK_MAIN reconnect must NOT delete new client entry
	s1, p1 := net.Pipe()
	go func() {
		_, _ = io.Copy(io.Discard, p1)
		_ = p1.Close()
	}()
	b.typeDeal(common.WORK_MAIN, conn.NewConn(s1), c1.Id, "0.27.17")

	s2, p2 := net.Pipe()
	go func() {
		_, _ = io.Copy(io.Discard, p2)
	}()
	b.typeDeal(common.WORK_MAIN, conn.NewConn(s2), c1.Id, "0.27.17")
	time.Sleep(80 * time.Millisecond)

	v, ok := b.Client.Load(c1.Id)
	if !ok {
		_ = p2.Close()
		t.Fatal("expected reconnected client to remain in Bridge.Client after old signal goroutine exited")
	}
	cl := v.(*Client)
	cl.mu.Lock()
	hasSig2 := cl.signal != nil
	cl.mu.Unlock()
	if !hasSig2 {
		_ = p2.Close()
		t.Fatal("expected newer signal connection to remain active after reconnect")
	}
	_ = p2.Close()
	time.Sleep(40 * time.Millisecond)

	// 2. Repeated invalid WORK_P2P guesses must trigger bridge auth throttling
	for i := 0; i < bridgeMaxAuthFails; i++ {
		sP2P, cP2P := net.Pipe()
		go func() {
			_, _ = cP2P.Write([]byte(crypt.Md5("wrong-p2p-guess")))
		}()
		b.typeDeal(common.WORK_P2P, conn.NewConn(sP2P), c1.Id, "0.27.17")
		_ = cP2P.Close()
	}
	if !b.isBridgeIPBlocked("pipe:0") {
		t.Fatal("expected repeated invalid WORK_P2P attempts to throttle source IP")
	}

	// 3. Config mode NEW_TASK for secret tunnel ignores server_port (stores Port=0)
	stopDrain := make(chan struct{})
	openedCh := make(chan *file.Tunnel, 2)
	var drainWG sync.WaitGroup
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		for {
			select {
			case <-stopDrain:
				return
			case tun := <-b.OpenTask:
				openedCh <- tun
			}
		}
	}()
	sCfg, cCfg := net.Pipe()
	doneCfg := make(chan struct{})
	go func() {
		b.getConfig(conn.NewConn(sCfg), false, c1)
		close(doneCfg)
	}()
	cc := conn.NewConn(cCfg)
	_, _ = cc.SendInfo(&file.Tunnel{
		Mode:     "secret",
		Ports:    "19999",
		Password: "secret-ignore-port-pw",
		Target:   &file.Target{TargetStr: "127.0.0.1:22"},
	}, common.NEW_TASK)
	if !cc.GetAddStatus() {
		_ = cCfg.Close()
		<-doneCfg
		close(stopDrain)
		drainWG.Wait()
		t.Fatal("expected NEW_TASK secret tunnel in config mode to succeed")
	}
	_ = cCfg.Close()
	<-doneCfg
	select {
	case tun := <-openedCh:
		if tun.Port != 0 || tun.Mode != "secret" {
			close(stopDrain)
			drainWG.Wait()
			t.Fatalf("expected secret task with Port=0, got %+v", tun)
		}
	case <-time.After(2 * time.Second):
		close(stopDrain)
		drainWG.Wait()
		t.Fatal("timed out waiting for opened secret task on OpenTask")
	}
	close(stopDrain)
	drainWG.Wait()
}

func TestWorkSecretAllowsP2PFallbackRelayWithoutSelfBan(t *testing.T) {
	b := setupBridgeTest(t, "appname = nps\nrunmode = dev\n")
	c1 := &file.Client{Id: 21, VerifyKey: "vkey-p2p-fb-21", Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = file.GetDb().NewClient(c1)
	defer func() { _ = file.GetDb().DelClient(c1.Id) }()

	p2pTask := &file.Tunnel{
		Id:       210,
		Mode:     "p2p",
		Status:   true,
		Password: "p2p-fallback-secret-pw",
		Client:   c1,
		Target:   &file.Target{TargetStr: "127.0.0.1:22"},
	}
	if err := file.GetDb().NewTask(p2pTask); err != nil {
		t.Fatalf("NewTask p2p: %v", err)
	}

	sSec, cSec := net.Pipe()
	defer cSec.Close()
	go func() {
		_, _ = cSec.Write([]byte(crypt.Md5("p2p-fallback-secret-pw")))
	}()
	done := make(chan struct{})
	go func() {
		b.typeDeal(common.WORK_SECRET, conn.NewConn(sSec), c1.Id, "0.27.20")
		close(done)
	}()

	select {
	case sec := <-b.SecretChan:
		if sec.Password != crypt.Md5("p2p-fallback-secret-pw") {
			t.Fatalf("unexpected secret password %q", sec.Password)
		}
		_ = sec.Conn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("expected WORK_SECRET to accept p2p fallback task instead of rejecting and banning IP")
	}
	<-done
	if b.isBridgeIPBlocked("pipe:0") {
		t.Fatal("p2p fallback through WORK_SECRET must not trigger secretLimiter ban")
	}
}

func TestBridgeChallengeAuthTLSLocalProxySSRFUDPAndLifecycle(t *testing.T) {
	b := setupBridgeTest(t, `
appname = nps
runmode = dev
allow_legacy_vkey_auth = false
allow_multi_ip = true
`)
	cli := &file.Client{Id: 31, VerifyKey: "vkey-challenge-31", Status: true, ConfigConnAllow: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	if err := file.GetDb().NewClient(cli); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = file.GetDb().DelClient(cli.Id) }()

	// 1. Legacy static md5(vkey) handshake must be rejected when allow_legacy_vkey_auth=false
	sLeg, cLeg := net.Pipe()
	doneLeg := make(chan struct{})
	go func() {
		b.cliProcess(conn.NewConn(sLeg))
		close(doneLeg)
	}()
	ccLeg := conn.NewConn(cLeg)
	_, _ = ccLeg.Write([]byte(common.CONN_TEST))
	_ = ccLeg.WriteLenContent([]byte(version.GetVersion()))
	_ = ccLeg.WriteLenContent([]byte(version.VERSION))
	_, _ = ccLeg.GetShortContent(32)
	go func() {
		_, _ = ccLeg.Write([]byte(common.Getverifyval(cli.VerifyKey)))
	}()
	if flag, err := ccLeg.ReadFlag(); err != nil || flag != common.VERIFY_EER {
		t.Fatalf("expected legacy vkey auth to be rejected with VERIFY_EER, got %q (%v)", flag, err)
	}
	_ = cLeg.Close()
	<-doneLeg
	b.clearBridgeAuthFail("pipe:0")

	// 2. Challenge-response auth over Bridge TLS succeeds
	crypt.InitTls()
	fp := crypt.GetServerCertFingerprint()
	if err := crypt.InitClientTlsFingerprint(fp); err != nil {
		t.Fatalf("InitClientTlsFingerprint: %v", err)
	}
	defer func() { _ = crypt.InitClientTls("", "") }()

	b.SetBridgeTLS(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				b.cliProcess(conn.NewConn(crypt.NewTlsServerConn(c)))
			}(raw)
		}
	}()
	client.SetBridgeTLS(true)
	defer client.SetBridgeTLS(false)
	nc, err := client.NewConn("tcp", cli.VerifyKey, ln.Addr().String(), common.WORK_CONFIG, "")
	if err != nil {
		_ = ln.Close()
		_ = b.Close()
		srvWG.Wait()
		t.Fatalf("NewConn over BridgeTLS + challenge-response failed: %v", err)
	}
	_ = nc.Close()
	_ = ln.Close()
	_ = b.Close()
	srvWG.Wait()
	_ = b.Close()

	// 3. LocalProxy SSRF protection, ip_limit enforcement, and UDP LocalProxy
	_ = setupBridgeTest(t, `
appname = nps
runmode = dev
ip_limit = true
`)
	var rlIP sync.Map
	bIP := NewTunnel(0, "tcp", true, &rlIP, 60)
	defer bIP.Close()
	// Unregistered IP must be blocked even when LocalProxy=true
	if _, err := bIP.SendLinkInfo(31, conn.NewLink(common.CONN_TCP, "93.184.216.34:80", false, false, "198.51.100.2:1234", true), nil); err == nil || !strings.Contains(err.Error(), "validation list") {
		t.Fatalf("expected ip_limit check to block unregistered LocalProxy caller, got %v", err)
	}
	bIP.Register.Store("198.51.100.2", time.Now().Add(time.Hour))
	// SSRF targets blocked by default
	for _, ssrfAddr := range []string{"127.0.0.1:8080", "[::1]:8080", "169.254.169.254:80"} {
		if _, err := bIP.SendLinkInfo(31, conn.NewLink(common.CONN_TCP, ssrfAddr, false, false, "198.51.100.2:1234", true), nil); err == nil {
			t.Fatalf("expected LocalProxy SSRF target %s to be blocked", ssrfAddr)
		}
	}

	// With local_proxy_allow_cidrs=127.0.0.1/32, UDP LocalProxy dials UDP (not TCP!)
	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 128)
		n, addr, err := udpEcho.ReadFromUDP(buf)
		if err == nil {
			_, _ = udpEcho.WriteToUDP(buf[:n], addr)
		}
	}()
	_ = beego.AppConfig.Set("local_proxy_allow_cidrs", "127.0.0.1/32")
	lkUDP := conn.NewLink(common.CONN_UDP, udpEcho.LocalAddr().String(), true, true, "198.51.100.2:1234", true)
	udpTarget, err := bIP.SendLinkInfo(31, lkUDP, nil)
	if err != nil {
		t.Fatalf("expected allowlisted UDP LocalProxy dial to succeed, got %v", err)
	}
	if lkUDP.Crypt || lkUDP.Compress {
		t.Fatal("expected LocalProxy link Crypt and Compress to be cleared")
	}
	_, _ = udpTarget.Write([]byte("local-udp-ping"))
	_ = udpTarget.SetReadDeadline(time.Now().Add(2 * time.Second))
	uResp := make([]byte, 32)
	un, err := udpTarget.Read(uResp)
	_ = udpTarget.Close()
	if err != nil || string(uResp[:un]) != "local-udp-ping" {
		t.Fatalf("expected UDP LocalProxy echo, got %q (%v)", string(uResp[:un]), err)
	}

	// 4. WORK_CONFIG rejects invalid ServerIp when allow_multi_ip=true
	bCfg := setupBridgeTest(t, "appname = nps\nrunmode = dev\nallow_multi_ip = true\n")
	cCfg := &file.Client{Id: 32, VerifyKey: "vkey-cfg-ip-32", Status: true, ConfigConnAllow: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = file.GetDb().NewClient(cCfg)
	defer func() { _ = file.GetDb().DelClient(cCfg.Id) }()

	sBadIP, cBadIP := net.Pipe()
	doneBadIP := make(chan struct{})
	go func() {
		bCfg.getConfig(conn.NewConn(sBadIP), false, cCfg)
		close(doneBadIP)
	}()
	ccBadIP := conn.NewConn(cBadIP)
	_, _ = ccBadIP.SendInfo(&file.Tunnel{Mode: "tcp", Ports: "24001", ServerIp: "invalid-ip!", Target: &file.Target{TargetStr: "127.0.0.1:80"}}, common.NEW_TASK)
	if ccBadIP.GetAddStatus() {
		t.Fatal("expected NEW_TASK with invalid ServerIp to fail")
	}
	_ = cBadIP.Close()
	<-doneBadIP

	// 5. Bridge.Close() tracks and unblocks active WORK_CONFIG and WORK_REGISTER goroutines cleanly
	sActCfg, cActCfg := net.Pipe()
	defer cActCfg.Close()
	sActReg, cActReg := net.Pipe()
	defer cActReg.Close()
	cfgReady := make(chan struct{})
	go func() {
		var isPubBool bool
		_ = binary.Read(cActCfg, binary.LittleEndian, &isPubBool)
		close(cfgReady)
	}()
	bCfg.typeDeal(common.WORK_CONFIG, conn.NewConn(sActCfg), cCfg.Id, "0.27.20")
	<-cfgReady
	bCfg.typeDeal(common.WORK_REGISTER, conn.NewConn(sActReg), cCfg.Id, "0.27.20")

	closedDone := make(chan error, 1)
	go func() {
		closedDone <- bCfg.Close()
	}()
	select {
	case err := <-closedDone:
		if err != nil {
			t.Fatalf("Bridge.Close returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Bridge.Close hung waiting for WORK_CONFIG / WORK_REGISTER goroutines")
	}
}
