package file

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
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

func TestGetTaskByMd5PasswordBlocksEmptyAndNonSecretAndHostCaseOverlap(t *testing.T) {
	db := InitDbForTest(t.TempDir())
	c := &Client{Id: 1, VerifyKey: "vkey-db-test-001", Status: true, Cnf: &Config{}, Flow: &Flow{}}
	if err := db.NewClient(c); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Rate.Stop()

	// Regular TCP tunnel with empty Password
	tcpTask := &Tunnel{Id: 1, Mode: "tcp", Port: 20001, Status: true, Client: c, Target: &Target{TargetStr: "127.0.0.1:22"}}
	if err := db.NewTask(tcpTask); err != nil {
		t.Fatalf("NewTask tcp: %v", err)
	}
	// Attack: md5("") must NEVER match the regular TCP tunnel!
	if matched := db.GetTaskByMd5Password(crypt.Md5("")); matched != nil {
		t.Fatalf("CRITICAL: GetTaskByMd5Password(md5(\"\")) matched non-secret tunnel %+v", matched)
	}
	// Secret tunnel with empty password must be rejected
	if err := db.NewTask(&Tunnel{Id: 2, Mode: "secret", Password: "", Client: c}); err == nil {
		t.Fatal("expected empty-password secret tunnel to be rejected")
	}
	// Valid secret tunnel matches its own md5(password)
	if err := db.NewTask(&Tunnel{Id: 3, Mode: "secret", Password: "strong-secret-key", Status: true, Client: c, Target: &Target{}}); err != nil {
		t.Fatalf("NewTask secret: %v", err)
	}
	if got := db.GetTaskByMd5Password(crypt.Md5("strong-secret-key")); got == nil || got.Id != 3 {
		t.Fatalf("expected secret tunnel 3, got %+v", got)
	}

	// Host case-insensitive and reverse-scheme ("all" over "http") collision checks
	if err := db.NewHost(&Host{Id: 1, Host: "app.example.com", Location: "/", Scheme: "http", Client: c, Target: &Target{}}); err != nil {
		t.Fatalf("NewHost 1: %v", err)
	}
	if !db.IsHostExist(&Host{Id: 2, Host: "App.Example.COM", Location: "/", Scheme: "http"}) {
		t.Fatal("expected case-insensitive host collision to be detected")
	}
	if !db.IsHostExist(&Host{Id: 3, Host: "app.example.com", Location: "/", Scheme: "all"}) {
		t.Fatal("expected scheme='all' over existing 'http' collision to be detected")
	}
}

func TestClientGetConnAtomicMaxConnAndTargetTrim(t *testing.T) {
	c := &Client{Id: 1, MaxConn: 5}
	var granted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.GetConn() {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	if granted.Load() != 5 {
		t.Fatalf("expected exactly 5 connections granted (MaxConn=5), got %d", granted.Load())
	}

	tg := &Target{TargetStr: "  127.0.0.1:8080\r\n\r\n  127.0.0.1:8081  \r\n"}
	got1, err1 := tg.GetRandomTarget()
	got2, err2 := tg.GetRandomTarget()
	if err1 != nil || err2 != nil {
		t.Fatalf("unexpected GetRandomTarget errors: %v, %v", err1, err2)
	}
	if !((got1 == "127.0.0.1:8080" && got2 == "127.0.0.1:8081") || (got1 == "127.0.0.1:8081" && got2 == "127.0.0.1:8080")) {
		t.Fatalf("expected trimmed round-robin targets, got %q and %q", got1, got2)
	}
}

func TestGetInfoByHostDeterministicExactPrecedenceAndConcurrentSafe(t *testing.T) {
	db := InitDbForTest(t.TempDir())
	c1 := &Client{Id: 1, VerifyKey: "vkey-host-prec-1", Status: true, Cnf: &Config{}, Flow: &Flow{}}
	c2 := &Client{Id: 2, VerifyKey: "vkey-host-prec-2", Status: true, Cnf: &Config{}, Flow: &Flow{}}
	_ = db.NewClient(c1)
	_ = db.NewClient(c2)
	defer func() {
		_ = db.DelClient(1)
		_ = db.DelClient(2)
	}()

	// Wildcard registered before exact host (both with empty Location)
	_ = db.NewHost(&Host{Id: 1, Host: "*.example.com", Scheme: "all", Location: "", Client: c1, Target: &Target{TargetStr: "10.0.0.1:80"}})
	_ = db.NewHost(&Host{Id: 2, Host: "api.example.com", Scheme: "all", Location: "", Client: c2, Target: &Target{TargetStr: "10.0.0.2:80"}})

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "http://api.example.com/v1/users", nil)
			h, err := db.GetInfoByHost("api.example.com", req)
			if err != nil || h.Id != 2 {
				t.Errorf("expected exact host Id=2 to beat wildcard Id=1 deterministically, got %+v (err=%v)", h, err)
			}
		}()
	}
	wg.Wait()

	// Path boundary check: /api rule must NOT hijack /apiv2
	_ = db.NewHost(&Host{Id: 3, Host: "api.example.com", Scheme: "all", Location: "/api", Client: c1, Target: &Target{TargetStr: "10.0.0.3:80"}})
	reqBoundary := httptest.NewRequest(http.MethodGet, "http://api.example.com/apiv2/users", nil)
	hBound, err := db.GetInfoByHost("api.example.com", reqBoundary)
	if err != nil || hBound.Id != 2 {
		t.Fatalf("expected /apiv2 to route to / host Id=2, not /api host Id=3: got %+v (%v)", hBound, err)
	}
	reqSub := httptest.NewRequest(http.MethodGet, "http://api.example.com/api/users", nil)
	hSub, err := db.GetInfoByHost("api.example.com", reqSub)
	if err != nil || hSub.Id != 3 {
		t.Fatalf("expected /api/users to route to /api host Id=3, got %+v (%v)", hSub, err)
	}

	// Loading clients.json with negative quotas clamps them to 0
	tmpLoad := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmpLoad, "conf"), 0755)
	_ = os.WriteFile(filepath.Join(tmpLoad, "conf", "clients.json"), []byte(`[{"Id":5,"VerifyKey":"vk-neg-load-5","Status":true,"RateLimit":-5,"MaxConn":-2,"MaxTunnelNum":-1,"Flow":{"FlowLimit":-10}}]`), 0600)
	dbLoad := InitDbForTest(tmpLoad)
	loadedCli, err := dbLoad.GetClient(5)
	if err != nil {
		t.Fatalf("load client 5: %v", err)
	}
	defer loadedCli.Rate.Stop()
	if loadedCli.RateLimit != 0 || loadedCli.MaxConn != 0 || loadedCli.MaxTunnelNum != 0 || loadedCli.Flow.FlowLimit != 0 {
		t.Fatalf("expected negative quotas clamped on load, got %+v", loadedCli)
	}
}

func TestAddConnClampsZeroHostLocationAndSecretHasTunnel(t *testing.T) {
	db := InitDbForTest(t.TempDir())
	c := &Client{
		Id:        10,
		VerifyKey: "vkey-reg-10",
		Status:    true,
		RateLimit: MaxRateLimitKB + 99999,
		Cnf:       &Config{},
		Flow:      &Flow{},
	}
	if err := db.NewClient(c); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = db.DelClient(c.Id) }()

	if c.RateLimit != MaxRateLimitKB {
		t.Fatalf("expected RateLimit clamped to MaxRateLimitKB (%d), got %d", MaxRateLimitKB, c.RateLimit)
	}

	// AddConn must never decrement NowConn below zero
	c.AddConn()
	if got := atomic.LoadInt32(&c.NowConn); got != 0 {
		t.Fatalf("expected NowConn to remain 0 on AddConn underflow, got %d", got)
	}
	c.CutConn()
	c.AddConn()
	c.AddConn()
	if got := atomic.LoadInt32(&c.NowConn); got != 0 {
		t.Fatalf("expected NowConn == 0 after matched CutConn/AddConn, got %d", got)
	}

	// Host Location normalization ensures "api" and "/api/" conflict cleanly
	h1 := &Host{Id: 10, Host: "norm.example.com", Scheme: "all", Location: "/api/", Client: c, Target: &Target{TargetStr: "127.0.0.1:8080"}}
	if err := db.NewHost(h1); err != nil {
		t.Fatalf("NewHost h1: %v", err)
	}
	if h1.Location != "/api" {
		t.Fatalf("expected canonicalized Location '/api', got %q", h1.Location)
	}
	if !db.IsHostExist(&Host{Host: "norm.example.com", Scheme: "http", Location: "api"}) {
		t.Fatal("expected IsHostExist to treat 'api' as equivalent to '/api'")
	}

	// HasTunnel must recognize secret/p2p tunnels by Mode+Password even when Port == 0
	secTun := &Tunnel{Id: 10, Port: 0, Mode: "secret", Password: "sec-match-password", Client: c, Target: &Target{TargetStr: "127.0.0.1:22"}}
	if err := db.NewTask(secTun); err != nil {
		t.Fatalf("NewTask secret: %v", err)
	}
	if !c.HasTunnel(&Tunnel{Mode: "secret", Password: "sec-match-password"}) {
		t.Fatal("expected HasTunnel to match existing same-client secret tunnel with Port == 0")
	}
	if c.HasTunnel(&Tunnel{Mode: "p2p", Password: "sec-match-password"}) {
		t.Fatal("expected HasTunnel not to confuse secret mode with p2p mode")
	}
}

func TestNewTaskWithQuotaAtomicAndMd5Index(t *testing.T) {
	db := InitDbForTest(t.TempDir())
	c := &Client{
		Id:           42,
		VerifyKey:    "vkey-quota-42",
		Status:       true,
		MaxTunnelNum: 3,
		Cnf:          &Config{},
		Flow:         &Flow{},
	}
	if err := db.NewClient(c); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = db.DelClient(c.Id) }()

	var wg sync.WaitGroup
	var okCount atomic.Int32
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tun := &Tunnel{
				Mode:     "secret",
				Password: "pwd-quota-" + string(rune('a'+idx)),
				Status:   true,
				Client:   c,
				Target:   &Target{TargetStr: "127.0.0.1:22"},
			}
			if err := db.NewTaskWithQuota(tun); err == nil {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if okCount.Load() != 3 {
		t.Fatalf("expected exactly 3 tasks under MaxTunnelNum=3, got %d", okCount.Load())
	}

	// Verify UpdateTask and DelTask keep O(1) MD5 index consistent
	first := &Tunnel{Mode: "p2p", Password: "p2p-old-password", Status: true, Client: c, Target: &Target{}}
	if err := db.NewTask(first); err != nil {
		t.Fatalf("NewTask p2p: %v", err)
	}
	if got := db.GetTaskByMd5Password(crypt.Md5("p2p-old-password")); got == nil || got.Id != first.Id {
		t.Fatalf("expected indexed task id=%d, got %+v", first.Id, got)
	}
	first.Lock()
	first.Password = "p2p-new-password"
	first.Unlock()
	_ = db.UpdateTask(first)
	if got := db.GetTaskByMd5Password(crypt.Md5("p2p-old-password")); got != nil {
		t.Fatal("old password should no longer resolve after UpdateTask")
	}
	if got := db.GetTaskByMd5Password(crypt.Md5("p2p-new-password")); got == nil || got.Id != first.Id {
		t.Fatalf("new password failed to resolve after UpdateTask: %+v", got)
	}
	_ = db.DelTask(first.Id)
	if got := db.GetTaskByMd5Password(crypt.Md5("p2p-new-password")); got != nil {
		t.Fatal("deleted task password should not resolve after DelTask")
	}
}
