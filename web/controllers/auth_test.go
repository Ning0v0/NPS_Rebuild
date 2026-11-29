package controllers_test

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/web/controllers"
	"github.com/Ning0v0/NPS_Rebuild/web/routers"
	beego "github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/server/web/session"
)

func setupTestWebApp(t *testing.T, confBody string) string {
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
	beego.BConfig.WebConfig.Session.SessionOn = true
	beego.BConfig.WebConfig.Session.SessionName = "nps_test_session"
	beego.BConfig.WebConfig.Session.SessionDisableHTTPOnly = false
	beego.BConfig.WebConfig.Session.SessionCookieSameSite = http.SameSiteLaxMode
	// Point views path to repo web/views
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	viewsPath := filepath.Clean(filepath.Join(wd, "..", "views"))
	beego.SetViewsPath(viewsPath)
	_ = beego.AddViewPath(viewsPath)

	// Re-initialize router cleanly
	beego.BeeApp = beego.NewHttpSever()
	routers.Init()
	beego.BeeApp.Handlers.Init()
	if beego.GlobalSessions == nil {
		sessConf := &session.ManagerConfig{
			CookieName:      beego.BConfig.WebConfig.Session.SessionName,
			EnableSetCookie: beego.BConfig.WebConfig.Session.SessionAutoSetCookie,
			Gclifetime:      beego.BConfig.WebConfig.Session.SessionGCMaxLifetime,
			DisableHTTPOnly: beego.BConfig.WebConfig.Session.SessionDisableHTTPOnly,
			CookieSameSite:  beego.BConfig.WebConfig.Session.SessionCookieSameSite,
		}
		if beego.GlobalSessions, err = session.NewManager("memory", sessConf); err != nil {
			t.Fatalf("session.NewManager: %v", err)
		}
	}

	file.InitDbForTest(tmp)
	return tmp
}

func doReq(method, target string, form url.Values, cookies []*http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	var bodyReader *strings.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	} else {
		bodyReader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, bodyReader)
	req.RemoteAddr = "127.0.0.1:12345"
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(rr, req)
	return rr
}

func TestAPIAuthBypassBlocked(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = strongpass
auth_crypt_key = 1234567812345678
`)

	ts := strconv.FormatInt(time.Now().Unix(), 10)
	forgedKey := crypt.Md5(ts) // When auth_key is empty, old NPS accepted md5(ts)

	rr := doReq(http.MethodGet, "/client/list?auth_key="+forgedKey+"&timestamp="+ts, nil, nil, nil)
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect on unauthenticated GET with empty auth_key, got %d", rr.Code)
	}

	rrPost := doReq(http.MethodPost, "/client/list", url.Values{
		"auth_key":  {forgedKey},
		"timestamp": {ts},
	}, nil, nil)
	if rrPost.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated POST with empty auth_key, got %d", rrPost.Code)
	}
}

func TestAPIAuthValidAndExpired(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = strongpass
auth_key = my_super_secret_api_key
auth_crypt_key = abcdef0123456789
`)

	now := time.Now().Unix()
	ts := strconv.FormatInt(now, 10)
	validKey := crypt.Md5("my_super_secret_api_key" + ts)

	rr := doReq(http.MethodPost, "/client/list", url.Values{
		"auth_key":  {validKey},
		"timestamp": {ts},
		"offset":    {"0"},
		"limit":     {"10"},
	}, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid API auth, got %d (%s)", rr.Code, rr.Body.String())
	}

	oldTs := strconv.FormatInt(now-120, 10)
	expiredKey := crypt.Md5("my_super_secret_api_key" + oldTs)
	rrExp := doReq(http.MethodPost, "/client/list", url.Values{
		"auth_key":  {expiredKey},
		"timestamp": {oldTs},
	}, nil, nil)
	if rrExp.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired API timestamp, got %d", rrExp.Code)
	}
}

func TestGetAuthKeyHardening(t *testing.T) {
	// Default auth_crypt_key must be rejected
	setupTestWebApp(t, `
appname = nps
runmode = dev
auth_key = my_secret
auth_crypt_key = 1234567812345678
`)
	rrGet := doReq(http.MethodGet, "/auth/getauthkey", nil, nil, nil)
	if rrGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /auth/getauthkey, got %d", rrGet.Code)
	}
	rrDef := doReq(http.MethodPost, "/auth/getauthkey", nil, nil, nil)
	var resp map[string]interface{}
	if err := json.Unmarshal(rrDef.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if resp["status"] != float64(0) {
		t.Fatalf("expected status 0 when using default auth_crypt_key, got %v", resp)
	}

	// Custom 16-byte auth_crypt_key + non-empty auth_key succeeds on POST
	setupTestWebApp(t, `
appname = nps
runmode = dev
auth_key = my_secret
auth_crypt_key = customkey1234567
`)
	rrOk := doReq(http.MethodPost, "/auth/getauthkey", nil, nil, nil)
	var respOk map[string]interface{}
	if err := json.Unmarshal(rrOk.Body.Bytes(), &respOk); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if respOk["status"] != float64(1) {
		t.Fatalf("expected status 1 with custom key, got %v", respOk)
	}
	rawHex, _ := respOk["crypt_auth_key"].(string)
	enc, err := hex.DecodeString(rawHex)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	plain, err := crypt.AesDecrypt(enc, []byte("customkey1234567"))
	if err != nil || string(plain) != "my_secret" {
		t.Fatalf("decrypted key mismatch: %q (%v)", plain, err)
	}
}

func TestSessionCSRFAndMultiUserAuthorization(t *testing.T) {
	adminHash, err := crypt.HashPassword("adminStrong!99")
	if err != nil {
		t.Fatalf("hash admin: %v", err)
	}
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = `+adminHash+`
allow_user_login = true
allow_user_register = false
auth_crypt_key = customkey1234567
`)

	user10Hash, _ := crypt.HashPassword("user10pass")
	user11Hash, _ := crypt.HashPassword("user11pass")
	db := file.GetDb()
	c10 := &file.Client{
		Id:          10,
		VerifyKey:   "vkey101010101010",
		Status:      true,
		WebUserName: "alice",
		WebPassword: user10Hash,
		Cnf:         &file.Config{},
		Flow:        &file.Flow{},
	}
	c11 := &file.Client{
		Id:          11,
		VerifyKey:   "vkey111111111111",
		Status:      true,
		WebUserName: "bob",
		WebPassword: user11Hash,
		Cnf:         &file.Config{},
		Flow:        &file.Flow{},
	}
	if err := db.NewClient(c10); err != nil {
		t.Fatalf("new c10: %v", err)
	}
	defer c10.Rate.Stop()
	if err := db.NewClient(c11); err != nil {
		t.Fatalf("new c11: %v", err)
	}
	defer c11.Rate.Stop()
	t11 := &file.Tunnel{
		Id:     20,
		Port:   19020,
		Mode:   "tcp",
		Status: true,
		Client: c11,
		Target: &file.Target{TargetStr: "127.0.0.1:8000"},
		Flow:   &file.Flow{},
	}
	db.JsonDb.Tasks.Store(t11.Id, t11)
	h11 := &file.Host{
		Id:     30,
		Host:   "bob.example.com",
		Scheme: "all",
		Client: c11,
		Target: &file.Target{TargetStr: "127.0.0.1:8000"},
		Flow:   &file.Flow{},
	}
	db.JsonDb.Hosts.Store(h11.Id, h11)

	// Verify login page template renders cleanly under Beego v2 and carries security headers
	loginPageRR := doReq(http.MethodGet, "/login/index", nil, nil, nil)
	if loginPageRR.Code != http.StatusOK || !strings.Contains(loginPageRR.Body.String(), "/login/verify") {
		t.Fatalf("expected 200 on GET /login/index, got %d", loginPageRR.Code)
	}
	if loginPageRR.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options header")
	}
	if loginPageRR.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("missing X-Frame-Options header")
	}
	if loginPageRR.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing Content-Security-Policy header")
	}

	// Log in as alice (clientId=10)
	loginRR := doReq(http.MethodPost, "/login/verify", url.Values{
		"username": {"alice"},
		"password": {"user10pass"},
	}, nil, nil)
	var loginResp map[string]interface{}
	if err := json.Unmarshal(loginRR.Body.Bytes(), &loginResp); err != nil || loginRR.Code != http.StatusOK || loginResp["status"] != float64(1) {
		t.Fatalf("alice login failed: %d %s (%v)", loginRR.Code, loginRR.Body.String(), err)
	}
	cookies := loginRR.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie on login")
	}

	// Fetch dashboard and client list GET pages to verify Beego v2 templates + CSRF token meta tag
	dashRR := doReq(http.MethodGet, "/index/index", nil, cookies, nil)
	if dashRR.Code != http.StatusOK || !strings.Contains(dashRR.Body.String(), "csrf-token") {
		t.Fatalf("expected 200 on GET /index/index, got %d", dashRR.Code)
	}
	pageRR := doReq(http.MethodGet, "/client/list", nil, cookies, nil)
	if pageRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /client/list, got %d", pageRR.Code)
	}
	re := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)
	m := re.FindStringSubmatch(pageRR.Body.String())
	if len(m) != 2 || m[1] == "" {
		t.Fatalf("csrf-token meta tag missing in HTML")
	}
	csrfHeaders := map[string]string{"X-CSRF-Token": m[1]}

	// 1) POST without CSRF token must be 403
	noCSRFRR := doReq(http.MethodPost, "/client/getclient", url.Values{"id": {"10"}}, cookies, nil)
	if noCSRFRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF token missing, got %d", noCSRFRR.Code)
	}

	// 2) Non-admin reading own client succeeds and omits WebPassword
	ownRR := doReq(http.MethodPost, "/client/getclient", url.Values{"id": {"10"}}, cookies, csrfHeaders)
	if ownRR.Code != http.StatusOK {
		t.Fatalf("expected 200 reading own client, got %d (%s)", ownRR.Code, ownRR.Body.String())
	}
	if strings.Contains(ownRR.Body.String(), "user10pass") || strings.Contains(ownRR.Body.String(), "$2a$") {
		t.Fatalf("response leaked WebPassword: %s", ownRR.Body.String())
	}

	// 3) Non-admin attempting admin/other-user actions must be blocked (403)
	forbiddenCalls := []struct {
		path string
		form url.Values
	}{
		{"/client/add", url.Values{"remark": {"evil"}}},
		{"/client/del", url.Values{"id": {"11"}}},
		{"/client/changestatus", url.Values{"id": {"11"}, "status": {"0"}}},
		{"/client/getclient", url.Values{"id": {"11"}}},
		{"/client/edit", url.Values{"id": {"11"}, "remark": {"pwn"}}},
		{"/index/add", url.Values{"client_id": {"11"}, "type": {"tcp"}}},
		{"/index/del", url.Values{"id": {"20"}}},
		{"/index/stop", url.Values{"id": {"20"}}},
		{"/index/start", url.Values{"id": {"20"}}},
		{"/index/delhost", url.Values{"id": {"30"}}},
	}
	for _, tc := range forbiddenCalls {
		rr := doReq(http.MethodPost, tc.path, tc.form, cookies, csrfHeaders)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for non-admin call %s %v, got %d (%s)", tc.path, tc.form, rr.Code, rr.Body.String())
		}
	}

	// 4) Non-admin HostList must never return bob's host (id 30) even if client_id=0
	hlRR := doReq(http.MethodPost, "/index/hostlist", url.Values{"client_id": {"0"}, "offset": {"0"}, "limit": {"50"}}, cookies, csrfHeaders)
	if hlRR.Code != http.StatusOK {
		t.Fatalf("expected 200 for hostlist, got %d", hlRR.Code)
	}
	if strings.Contains(hlRR.Body.String(), "bob.example.com") {
		t.Fatalf("hostlist leaked another user's host: %s", hlRR.Body.String())
	}

	// Silence unused import check for controllers package
	_ = controllers.BaseController{}
}

func TestHealthzAndMetricsEndpoints(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
auth_key = metrics_secret_key
metrics_enabled = false
`)

	// /healthz always returns 200 JSON
	hzRR := doReq(http.MethodGet, "/healthz", nil, nil, nil)
	if hzRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", hzRR.Code)
	}
	var hz map[string]interface{}
	if err := json.Unmarshal(hzRR.Body.Bytes(), &hz); err != nil || hz["status"] != "ok" {
		t.Fatalf("unexpected /healthz body: %s (%v)", hzRR.Body.String(), err)
	}

	// /metrics is 403 when metrics_enabled=false and unauthenticated
	mDeny := doReq(http.MethodGet, "/metrics", nil, nil, nil)
	if mDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthenticated /metrics when disabled, got %d", mDeny.Code)
	}

	// /metrics succeeds with valid API auth
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := crypt.Md5("metrics_secret_key" + ts)
	mAuthed := doReq(http.MethodGet, "/metrics?auth_key="+sig+"&timestamp="+ts, nil, nil, nil)
	if mAuthed.Code != http.StatusOK || !strings.Contains(mAuthed.Body.String(), "nps_clients_total") {
		t.Fatalf("expected 200 Prometheus metrics with API auth, got %d (%s)", mAuthed.Code, mAuthed.Body.String())
	}

	// /metrics succeeds openly when metrics_enabled=true
	setupTestWebApp(t, `
appname = nps
runmode = dev
metrics_enabled = true
`)
	mOpen := doReq(http.MethodGet, "/metrics", nil, nil, nil)
	if mOpen.Code != http.StatusOK || !strings.Contains(mOpen.Body.String(), "nps_flow_inlet_bytes_total") {
		t.Fatalf("expected 200 on /metrics when enabled, got %d (%s)", mOpen.Code, mOpen.Body.String())
	}
}
