package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Ning0v0/NPS_Rebuild/lib/file"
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
	if dash["inletFlowCount"] != 200 || dash["exportFlowCount"] != 400 {
		t.Fatalf("unexpected flow totals in dashboard: in=%v out=%v", dash["inletFlowCount"], dash["exportFlowCount"])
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
}
