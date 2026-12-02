package server

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/Ning0v0/NPS_Rebuild/server/test"
	beego "github.com/beego/beego/v2/server/web"
)

func TestGetTunnelDealClientDataAndDashboard(t *testing.T) {
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	confPath := filepath.Join(confDir, "nps.conf")
	if err := os.WriteFile(confPath, []byte("appname = nps\nrunmode = dev\nbridge_type = tcp\n"), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}

	db := file.InitDbForTest(tmp)
	c := &file.Client{
		Id:        1,
		VerifyKey: "testkey123456789",
		Status:    true,
		Cnf:       &file.Config{},
		Flow:      &file.Flow{},
	}
	if err := db.NewClient(c); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Rate.Stop()

	tun := &file.Tunnel{
		Id:     1,
		Port:   18080,
		Mode:   "tcp",
		Status: true,
		Client: c,
		Target: &file.Target{TargetStr: "127.0.0.1:80"},
		Flow:   &file.Flow{},
	}
	if err := db.NewTask(tun); err != nil {
		t.Fatalf("NewTask: %v", err)
	}
	tun.Flow.Add(120, 340)

	h := &file.Host{
		Id:     1,
		Host:   "test.example.com",
		Scheme: "all",
		Client: c,
		Target: &file.Target{TargetStr: "127.0.0.1:80"},
		Flow:   &file.Flow{},
	}
	if err := db.NewHost(h); err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	h.Flow.Add(80, 60)

	list, cnt := GetTunnel(0, 10, "tcp", 1, "")
	if cnt != 1 || len(list) != 1 || list[0].Id != 1 {
		t.Fatalf("unexpected GetTunnel result: cnt=%d list=%+v", cnt, list)
	}

	dash := GetDashboardData()
	if dash["inletFlowCount"] != int64(200) || dash["exportFlowCount"] != int64(400) {
		t.Fatalf("unexpected flow totals in dashboard: in=%v (%T) out=%v (%T)", dash["inletFlowCount"], dash["inletFlowCount"], dash["exportFlowCount"], dash["exportFlowCount"])
	}
	if _, ok := dash["io_send"]; !ok {
		t.Fatal("expected io_send key to always be present in dashboard data")
	}
	if _, ok := dash["io_recv"]; !ok {
		t.Fatal("expected io_recv key to always be present in dashboard data")
	}

	// StartTask on an invalid port (port=0, tcp) must propagate AddTask error instead of setting Status=true
	badTask := &file.Tunnel{Id: 99, Port: 0, Mode: "tcp", Status: false, Client: c, Target: &file.Target{TargetStr: "127.0.0.1:80"}}
	_ = db.NewTask(badTask)
	if err := StartTask(99); err == nil {
		t.Fatal("expected StartTask to return error when AddTask fails")
	}
	if got, _ := db.GetTask(99); got.Status {
		t.Fatal("expected task Status to remain false when StartTask fails")
	}

	// Verify InitFromCsv with public_vkey does NOT hijack Task ID 1 in RunList
	tmp2 := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmp2, "conf"), 0755)
	conf2 := filepath.Join(tmp2, "conf", "nps.conf")
	_ = os.WriteFile(conf2, []byte("appname = nps\nrunmode = dev\npublic_vkey = pubtest123\n"), 0600)
	_ = beego.LoadAppConfig("ini", conf2)
	RunList.Range(func(k, _ interface{}) bool {
		RunList.Delete(k)
		return true
	})
	db2 := file.InitDbForTest(tmp2)
	stoppedT1 := &file.Tunnel{
		Id:       1,
		Port:     0,
		Mode:     "secret",
		Password: "secret-task-1",
		Status:   false,
		Client:   c,
		Target:   &file.Target{TargetStr: "127.0.0.1:80"},
	}
	_ = db2.NewTask(stoppedT1)
	InitFromCsv()
	defer func() {
		db2.JsonDb.Clients.Range(func(k, v interface{}) bool {
			_ = db2.DelClient(k.(int))
			return true
		})
	}()
	if _, occupied := RunList.Load(1); occupied {
		t.Fatal("InitFromCsv wrongly stored public_vkey client ID 1 into RunList, blocking stopped Task #1")
	}
	if err := StartTask(1); err != nil {
		t.Fatalf("StartTask(1) failed after InitFromCsv: %v", err)
	}
	if err := StopServer(1); err != nil {
		t.Fatalf("StopServer(1) for secret task failed: %v", err)
	}
}

func TestShutdownClosesSharedPortMuxListener(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc port: %v", err)
	}
	sharedPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	tmp := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmp, "conf"), 0755)
	confPath := filepath.Join(tmp, "conf", "nps.conf")
	body := fmt.Sprintf("appname = nps\nrunmode = dev\nbridge_port = %d\nhttp_proxy_port = %d\n", sharedPort, sharedPort)
	_ = os.WriteFile(confPath, []byte(body), 0600)
	_ = beego.LoadAppConfig("ini", confPath)

	connection.InitConnectionService()
	Shutdown()

	// After Shutdown(), the shared port must be released and re-bindable immediately
	rebind, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", sharedPort))
	if err != nil {
		t.Fatalf("expected shared pmux port %d to be closed by Shutdown: %v", sharedPort, err)
	}
	_ = rebind.Close()
}

func TestGetTunnelAllClientsDashboardIPLimitAndSharedPmuxConfig(t *testing.T) {
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	_ = os.MkdirAll(confDir, 0755)
	confPath := filepath.Join(confDir, "nps.conf")
	body := "appname = nps\nrunmode = dev\nbridge_type = tcp\nbridge_port = 8024\nweb_port = 8024\nhttp_proxy_port = 8024\nhttps_proxy_port = 8024\nhttps_just_proxy = true\nip_limit = 1\n"
	if err := os.WriteFile(confPath, []byte(body), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}

	db := file.InitDbForTest(tmp)
	c5 := &file.Client{Id: 5, VerifyKey: "vkey-srv-test-5", Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = db.NewClient(c5)
	defer func() { _ = db.DelClient(5) }()

	_ = db.NewTask(&file.Tunnel{Id: 5, Port: 19222, Mode: "tcp", Status: false, Client: c5, Target: &file.Target{TargetStr: "127.0.0.1:22"}})
	list, cnt := GetTunnel(0, 10, "", 0, "")
	if cnt != 1 || len(list) != 1 || list[0].Id != 5 {
		t.Fatalf("expected GetTunnel(type='', clientId=0) to return client 5 tunnel, got cnt=%d list=%+v", cnt, list)
	}

	dash := GetDashboardData()
	if dash["ipLimit"] != "true" {
		t.Fatalf("expected ipLimit='true' when ip_limit=1, got %v", dash["ipLimit"])
	}

	// Shared pmux ports on bridge_port must pass config check without fatal
	test.TestServerConfig()
}
