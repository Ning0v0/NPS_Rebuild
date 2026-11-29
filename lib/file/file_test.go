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

func TestJsonDbLegacyMigrationAndSpecialSeparator(t *testing.T) {
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}

	// Write legacy "\n*#*"-delimited clients.json
	legacy := `{"Id":7,"VerifyKey":"legacyvkey123456","Remark":"from-legacy","Status":true,"Cnf":{},"Flow":{}}` + "\n*#*"
	if err := os.WriteFile(filepath.Join(confDir, "clients.json"), []byte(legacy), 0600); err != nil {
		t.Fatalf("write legacy clients.json: %v", err)
	}

	db := InitDbForTest(tmp)
	c, err := db.GetClient(7)
	if err != nil || c.Remark != "from-legacy" {
		t.Fatalf("failed to load legacy client: %+v (%v)", c, err)
	}
	defer c.Rate.Stop()

	// Save a remark containing the old "\n*#*" delimiter — standard JSON array must preserve it intact!
	c.Remark = "contains\n*#*delimiter"
	db.JsonDb.StoreClientsToJsonFile()

	raw, err := os.ReadFile(filepath.Join(confDir, "clients.json"))
	if err != nil {
		t.Fatalf("read saved clients.json: %v", err)
	}
	if len(raw) == 0 || raw[0] != '[' {
		t.Fatalf("expected standard JSON array format, got: %q", string(raw))
	}

	db2 := InitDbForTest(tmp)
	c2, err := db2.GetClient(7)
	if err != nil || c2.Remark != "contains\n*#*delimiter" {
		t.Fatalf("round-trip remark with delimiter failed: %+v (%v)", c2, err)
	}
	defer c2.Rate.Stop()
}

func TestHostWildcardValidationAndMatching(t *testing.T) {
	if IsValidHostPattern("*") || IsValidHostPattern("*a*") || IsValidHostPattern("*.") || IsValidHostPattern("*.com") {
		t.Fatal("unsafe wildcard host patterns must be rejected")
	}
	if !IsValidHostPattern("*.example.com") || !IsValidHostPattern("api.example.com") {
		t.Fatal("valid host patterns must be accepted")
	}
	if !MatchHost("*.example.com", "sub.example.com") || !MatchHost("*.example.com", "a.b.example.com") {
		t.Fatal("expected wildcard subdomain match")
	}
	if MatchHost("*.example.com", "example.com") || MatchHost("*.example.com", "evil-example.com") || MatchHost("*.example.com", "example.com.attacker.org") {
		t.Fatal("wildcard must not match apex, prefix-spoofed, or suffix-spoofed hosts")
	}
}
