package file

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestJsonDbLoadMissingAndRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}

	// Loading missing files must not panic
	db := InitDbForTest(tmp)

	c1 := &Client{
		Id:        1,
		VerifyKey: "vkey111111111111",
		Status:    true,
		Cnf:       &Config{},
		Flow:      &Flow{InletFlow: 100, ExportFlow: 200, FlowLimit: 50},
	}
	c2 := &Client{
		Id:        2,
		VerifyKey: "vkey222222222222",
		Status:    true,
		Cnf:       &Config{},
		Flow:      &Flow{InletFlow: 500, ExportFlow: 50, FlowLimit: 10},
	}
	if err := db.NewClient(c1); err != nil {
		t.Fatalf("NewClient c1: %v", err)
	}
	defer c1.Rate.Stop()
	if err := db.NewClient(c2); err != nil {
		t.Fatalf("NewClient c2: %v", err)
	}
	defer c2.Rate.Stop()

	// Sorting by known and unknown keys must work without panic or lock copy
	list, cnt := db.GetClientList(0, 10, "", "InletFlow", "asc", 0)
	if cnt != 2 || len(list) != 2 || list[0].Id != 2 {
		t.Fatalf("unexpected sorted client list: cnt=%d list=%+v", cnt, list)
	}
	listUnknown, _ := db.GetClientList(0, 10, "", "NonExistentKey", "desc", 0)
	if len(listUnknown) != 2 {
		t.Fatalf("expected 2 clients for unknown sort key, got %d", len(listUnknown))
	}

	// Reload from disk in fresh instance
	reloaded := InitDbForTest(tmp)
	if got, err := reloaded.GetClient(2); err != nil || got.VerifyKey != "vkey222222222222" {
		t.Fatalf("reloaded GetClient(2) = %+v, err=%v", got, err)
	}
	reloaded.JsonDb.Clients.Range(func(_, v interface{}) bool {
		if cl := v.(*Client); cl.Rate != nil {
			cl.Rate.Stop()
		}
		return true
	})

	// Host matching
	hRoot := &Host{Id: 1, Host: "*.example.com", Location: "/", Scheme: "all", Client: c1, Target: &Target{TargetStr: "127.0.0.1:8080"}}
	hApi := &Host{Id: 2, Host: "api.example.com", Location: "/api", Scheme: "http", Client: c1, Target: &Target{TargetStr: "127.0.0.1:8081"}}
	if err := db.NewHost(hRoot); err != nil {
		t.Fatalf("NewHost hRoot: %v", err)
	}
	if err := db.NewHost(hApi); err != nil {
		t.Fatalf("NewHost hApi: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://api.example.com/api/v1", nil)
	req.RequestURI = "/api/v1"
	matched, err := db.GetInfoByHost("api.example.com", req)
	if err != nil || matched.Id != 2 {
		t.Fatalf("GetInfoByHost matched = %+v, err=%v", matched, err)
	}
}
