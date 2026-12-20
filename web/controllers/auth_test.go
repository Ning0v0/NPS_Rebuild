package controllers_test

import (
	"crypto/sha256"
	"crypto/tls"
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

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/Ning0v0/NPS_Rebuild/server/tool"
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
	common.SetActiveConfigPath(confPath)
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}
	beego.BConfig.CopyRequestBody = true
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
	return doReqWithTLS(method, target, form, cookies, headers, true, "127.0.0.1:12345")
}

func doPlainHTTPReq(method, target string, form url.Values, cookies []*http.Cookie, headers map[string]string, remoteAddr string) *httptest.ResponseRecorder {
	return doReqWithTLS(method, target, form, cookies, headers, false, remoteAddr)
}

func doReqWithTLS(method, target string, form url.Values, cookies []*http.Cookie, headers map[string]string, useTLS bool, remoteAddr string) *httptest.ResponseRecorder {
	var bodyReader *strings.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	} else {
		bodyReader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, bodyReader)
	req.RemoteAddr = remoteAddr
	if useTLS {
		req.TLS = &tls.ConnectionState{}
	}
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
	// 1. Legacy MD5 auth_key is disabled by default unless allow_legacy_md5_api=true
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

	rrDefaultDeny := doReq(http.MethodPost, "/client/list", url.Values{
		"auth_key":  {validKey},
		"timestamp": {ts},
		"offset":    {"0"},
		"limit":     {"10"},
	}, nil, nil)
	if rrDefaultDeny.Code != http.StatusUnauthorized {
		t.Fatalf("expected legacy MD5 auth_key to be rejected when allow_legacy_md5_api is false/unset, got %d", rrDefaultDeny.Code)
	}

	// 2. When allow_legacy_md5_api=true is explicitly set, valid MD5 succeeds and expired fails
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = strongpass
auth_key = my_super_secret_api_key
auth_crypt_key = abcdef0123456789
allow_legacy_md5_api = true
`)

	rr := doReq(http.MethodPost, "/client/list", url.Values{
		"auth_key":  {validKey},
		"timestamp": {ts},
		"offset":    {"0"},
		"limit":     {"10"},
	}, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid API auth with allow_legacy_md5_api=true, got %d (%s)", rr.Code, rr.Body.String())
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

	// Unauthenticated /healthz returns minimal 200 JSON without leaking version/counts
	hzRR := doReq(http.MethodGet, "/healthz", nil, nil, nil)
	if hzRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", hzRR.Code)
	}
	var hz map[string]interface{}
	if err := json.Unmarshal(hzRR.Body.Bytes(), &hz); err != nil || hz["status"] != "ok" {
		t.Fatalf("unexpected /healthz body: %s (%v)", hzRR.Body.String(), err)
	}
	if _, leaked := hz["version"]; leaked {
		t.Fatalf("unauthenticated /healthz should not expose version/telemetry: %s", hzRR.Body.String())
	}
	// Loopback plain HTTP /healthz probe succeeds for Docker/K8s; remote plain HTTP /healthz is redirected
	hzLocal := doPlainHTTPReq(http.MethodGet, "/healthz", nil, nil, nil, "127.0.0.1:4567")
	if hzLocal.Code != http.StatusOK {
		t.Fatalf("expected 200 on loopback HTTP /healthz probe, got %d", hzLocal.Code)
	}
	hzRemote := doPlainHTTPReq(http.MethodGet, "http://198.51.100.1/healthz", nil, nil, nil, "198.51.100.77:4567")
	if hzRemote.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 on non-loopback plain HTTP /healthz with IP host, got %d", hzRemote.Code)
	}

	// /metrics is 403 when metrics_enabled=false and unauthenticated
	mDeny := doReq(http.MethodGet, "/metrics", nil, nil, nil)
	if mDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthenticated /metrics when disabled, got %d", mDeny.Code)
	}

	// /metrics succeeds with valid HMAC-SHA256 + X-NPS-Nonce auth
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := "metrics-nonce-1"
	hmacSig := crypt.HmacSha256("metrics_secret_key", ts+"\n"+nonce+"\nGET\n/metrics")
	mAuthed := doReq(http.MethodGet, "/metrics", nil, nil, map[string]string{
		"X-NPS-Signature": hmacSig,
		"X-NPS-Timestamp": ts,
		"X-NPS-Nonce":     nonce,
	})
	if mAuthed.Code != http.StatusOK || !strings.Contains(mAuthed.Body.String(), "nps_clients_total") {
		t.Fatalf("expected 200 Prometheus metrics with HMAC API auth, got %d (%s)", mAuthed.Code, mAuthed.Body.String())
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

func TestCycle1ModePortAllowlistWildcardPasswordLeakAndAutoRouter(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
allow_user_login = true
allow_ports = 20000-20010
`)
	tool.InitAllowPort()

	userHash, _ := crypt.HashPassword("alicepass")
	db := file.GetDb()
	c1 := &file.Client{
		Id:              10,
		VerifyKey:       "vkey-cycle1-0001",
		Status:          true,
		ConfigConnAllow: false,
		WebUserName:     "alice",
		WebPassword:     userHash,
		Cnf:             &file.Config{},
		Flow:            &file.Flow{},
	}
	if err := db.NewClient(c1); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c1.Rate.Stop()

	// Seed a secret tunnel owned by alice
	tSecret := &file.Tunnel{
		Id:       50,
		Port:     0,
		Mode:     "secret",
		Password: "secret-key-cycle1",
		Status:   true,
		Client:   c1,
		Target:   &file.Target{TargetStr: "127.0.0.1:8080"},
		Flow:     &file.Flow{},
	}
	db.JsonDb.Tasks.Store(tSecret.Id, tSecret)

	// Log in with a pre-planted session cookie to verify SessionRegenerateID rotates SID
	preCookie := &http.Cookie{Name: "nps_test_session", Value: "attacker-fixed-sid"}
	loginRR := doReq(http.MethodPost, "/login/verify", url.Values{
		"username": {"alice"},
		"password": {"alicepass"},
	}, []*http.Cookie{preCookie}, nil)
	cookies := loginRR.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Value == "attacker-fixed-sid" {
		t.Fatalf("expected session ID to rotate on login, got cookies=%v", cookies)
	}

	pageRR := doReq(http.MethodGet, "/client/list", nil, cookies, nil)
	re := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)
	m := re.FindStringSubmatch(pageRR.Body.String())
	if len(m) != 2 {
		t.Fatal("missing csrf token")
	}
	csrf := map[string]string{"X-CSRF-Token": m[1]}

	// 1. Tunnel JSON must NEVER expose Client.WebPassword hash
	tunRR := doReq(http.MethodPost, "/index/gettunnel", url.Values{"client_id": {"10"}, "offset": {"0"}, "limit": {"10"}}, cookies, csrf)
	if strings.Contains(tunRR.Body.String(), "$2a$") || strings.Contains(tunRR.Body.String(), "WebPassword") {
		t.Fatalf("gettunnel leaked WebPassword: %s", tunRR.Body.String())
	}

	// 2. Reject internal modes (webServer / httpHostServer)
	badModeRR := doReq(http.MethodPost, "/index/add", url.Values{"type": {"webServer"}, "port": {"0"}, "client_id": {"10"}}, cookies, csrf)
	if !strings.Contains(badModeRR.Body.String(), `"status": 0`) && !strings.Contains(badModeRR.Body.String(), `"status":0`) {
		t.Fatalf("expected invalid mode webServer to be rejected, got: %s", badModeRR.Body.String())
	}

	// 3. Block allow_ports bypass via Edit (secret -> tcp on disallowed port 22)
	bypassRR := doReq(http.MethodPost, "/index/edit", url.Values{
		"id":        {"50"},
		"client_id": {"10"},
		"type":      {"tcp"},
		"port":      {"22"},
		"target":    {"127.0.0.1:8080"},
	}, cookies, csrf)
	if !strings.Contains(bypassRR.Body.String(), `"status": 0`) && !strings.Contains(bypassRR.Body.String(), `"status":0`) {
		t.Fatalf("expected secret->tcp allow_ports bypass to be rejected, got: %s", bypassRR.Body.String())
	}

	// 4. Non-admin cannot add wildcard host
	wildRR := doReq(http.MethodPost, "/index/addhost", url.Values{
		"client_id": {"10"},
		"host":      {"*.example.com"},
		"scheme":    {"all"},
		"target":    {"127.0.0.1:8080"},
	}, cookies, csrf)
	if wildRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin wildcard host, got %d (%s)", wildRR.Code, wildRR.Body.String())
	}

	// 5. Non-admin cannot self-enable ConfigConnAllow via /client/edit
	editSelfRR := doReq(http.MethodPost, "/client/edit", url.Values{
		"id":                {"10"},
		"config_conn_allow": {"true"},
		"remark":            {"updated"},
	}, cookies, csrf)
	if editSelfRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on self edit, got %d (%s)", editSelfRR.Code, editSelfRR.Body.String())
	}
	if updatedC, _ := db.GetClient(10); updatedC.ConfigConnAllow {
		t.Fatal("non-admin was able to self-enable ConfigConnAllow!")
	}

	// 6. Unexported BaseController helper must NOT be reachable via AutoRouter
	autoRR := doReq(http.MethodGet, "/index/checkuserauth", nil, cookies, nil)
	if autoRR.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on /index/checkuserauth, got %d", autoRR.Code)
	}

	// 7. Cross-site logout CSRF via Sec-Fetch-Site: cross-site, cross-origin Referer, or POST without valid CSRF is rejected
	logoutRR := doReq(http.MethodGet, "/login/out", nil, cookies, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if logoutRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site /login/out, got %d", logoutRR.Code)
	}
	logoutRefRR := doReq(http.MethodGet, "/login/out", nil, cookies, map[string]string{"Referer": "https://evil.attacker.example/csrf"})
	if logoutRefRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin Referer /login/out, got %d", logoutRefRR.Code)
	}
	logoutPostBadCSRF := doReq(http.MethodPost, "/login/out", url.Values{"_csrf": {"wrong-token"}}, cookies, nil)
	if logoutPostBadCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on POST /login/out with wrong CSRF token, got %d", logoutPostBadCSRF.Code)
	}
	logoutPostOK := doReq(http.MethodPost, "/login/out", url.Values{"_csrf": {csrf["X-CSRF-Token"]}}, cookies, nil)
	if logoutPostOK.Code != http.StatusFound {
		t.Fatalf("expected 302 on POST /login/out with valid CSRF token, got %d", logoutPostOK.Code)
	}
}

func TestRegistrationRateLimitAndPasswordMaxLength(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
allow_user_register = true
`)

	// Overlong password (>72 bytes) rejected cleanly
	overRR := doReq(http.MethodPost, "/login/register", url.Values{
		"username": {"longpassuser"},
		"password": {strings.Repeat("a", 80)},
	}, nil, nil)
	if strings.Contains(overRR.Body.String(), `"status": 1`) || strings.Contains(overRR.Body.String(), `"status":1`) {
		t.Fatalf("expected >72-byte password registration to fail: %s", overRR.Body.String())
	}

	// Rate limit kicks in after 5 attempts from same IP
	var hit429 bool
	for i := 0; i < 6; i++ {
		rr := doReq(http.MethodPost, "/login/register", url.Values{
			"username": {"reguser" + strconv.Itoa(i)},
			"password": {"validpass123"},
		}, nil, nil)
		if rr.Code == http.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatal("expected HTTP 429 rate limit on repeated registrations from same IP")
	}
	file.GetDb().JsonDb.Clients.Range(func(_, v interface{}) bool {
		if cl := v.(*file.Client); cl.Rate != nil {
			cl.Rate.Stop()
		}
		return true
	})
}

func TestHMACSHA256HeaderAPIAuth(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
auth_key = hmac_strong_api_secret
metrics_enabled = false
`)

	ts := strconv.FormatInt(time.Now().Unix(), 10)
	// Missing X-NPS-Nonce is rejected by default (hmac_require_nonce=true)
	listSigNoNonce := crypt.HmacSha256("hmac_strong_api_secret", ts+"\nPOST\n/client/list")
	if rrNoNonce := doReq(http.MethodPost, "/client/list", url.Values{"offset": {"0"}, "limit": {"10"}}, nil, map[string]string{
		"X-NPS-Signature": listSigNoNonce,
		"X-NPS-Timestamp": ts,
	}); rrNoNonce.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when X-NPS-Nonce omitted under default hmac_require_nonce=true, got %d", rrNoNonce.Code)
	}

	// Nonce + Body SHA-256 succeeds and prevents path replay, nonce replay, AND body tampering
	formVals := url.Values{"offset": {"0"}, "limit": {"10"}}
	encodedBody := []byte(formVals.Encode())
	sum := sha256.Sum256(encodedBody)
	bodyHex := hex.EncodeToString(sum[:])
	nonce := "unique-nonce-v0278-1"
	signedWithNonce := crypt.HmacSha256("hmac_strong_api_secret", ts+"\n"+nonce+"\nPOST\n/client/list\n"+bodyHex)
	nonceHeaders := map[string]string{
		"X-NPS-Signature":   signedWithNonce,
		"X-NPS-Timestamp":   ts,
		"X-NPS-Nonce":       nonce,
		"X-NPS-Body-SHA256": bodyHex,
	}
	if rr1 := doReq(http.MethodPost, "/client/list", formVals, nil, nonceHeaders); rr1.Code != http.StatusOK {
		t.Fatalf("expected first nonce+body signed request to succeed, got %d (%s)", rr1.Code, rr1.Body.String())
	}
	// Exact same nonce replayed must be rejected!
	if rrReplay := doReq(http.MethodPost, "/client/list", formVals, nil, nonceHeaders); rrReplay.Code != http.StatusUnauthorized {
		t.Fatalf("expected replayed nonce to return 401, got %d", rrReplay.Code)
	}
	// Replaying a valid signature against a different endpoint (/client/del) must be rejected!
	noncePath := "unique-nonce-v0278-path"
	sigPath := crypt.HmacSha256("hmac_strong_api_secret", ts+"\n"+noncePath+"\nPOST\n/client/list")
	if rrTamper := doReq(http.MethodPost, "/client/del", url.Values{"id": {"1"}}, nil, map[string]string{
		"X-NPS-Signature": sigPath,
		"X-NPS-Timestamp": ts,
		"X-NPS-Nonce":     noncePath,
	}); rrTamper.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when replaying HMAC signature on different path, got %d", rrTamper.Code)
	}
	// Valid HMAC-SHA256 with Nonce also works for /metrics
	metricsNonce := "unique-nonce-v0278-metrics"
	metricsSig := crypt.HmacSha256("hmac_strong_api_secret", ts+"\n"+metricsNonce+"\nGET\n/metrics")
	rrMet := doReq(http.MethodGet, "/metrics", nil, nil, map[string]string{
		"X-NPS-Signature": metricsSig,
		"X-NPS-Timestamp": ts,
		"X-NPS-Nonce":     metricsNonce,
	})
	if rrMet.Code != http.StatusOK || !strings.Contains(rrMet.Body.String(), "nps_clients_total") {
		t.Fatalf("expected 200 on /metrics with HMAC-SHA256 auth, got %d", rrMet.Code)
	}
	// Tampered body with fresh nonce must be rejected!
	nonce2 := "unique-nonce-v0278-2"
	sig2 := crypt.HmacSha256("hmac_strong_api_secret", ts+"\n"+nonce2+"\nPOST\n/client/list\n"+bodyHex)
	tamperedForm := url.Values{"offset": {"0"}, "limit": {"999"}}
	if rrBodyTamper := doReq(http.MethodPost, "/client/list", tamperedForm, nil, map[string]string{
		"X-NPS-Signature":   sig2,
		"X-NPS-Timestamp":   ts,
		"X-NPS-Nonce":       nonce2,
		"X-NPS-Body-SHA256": bodyHex,
	}); rrBodyTamper.Code != http.StatusUnauthorized {
		t.Fatalf("expected tampered body to return 401, got %d", rrBodyTamper.Code)
	}
}

func TestTrustedProxiesAndNegativeQuotaClamping(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
trusted_proxies = 127.0.0.1,10.0.0.0/8
`)

	// Attacker behind trusted proxy (127.0.0.1) with X-Forwarded-For=198.51.100.1 fails 10 times
	for i := 0; i < 10; i++ {
		_ = doReq(http.MethodPost, "/login/verify", url.Values{
			"username": {"admin"},
			"password": {"wrong"},
		}, nil, map[string]string{"X-Forwarded-For": "198.51.100.1"})
	}
	// Another legitimate user behind the same proxy (X-Forwarded-For=198.51.100.2) must NOT be locked out!
	rrLegit := doReq(http.MethodPost, "/login/verify", url.Values{
		"username": {"admin"},
		"password": {"adminpass"},
	}, nil, map[string]string{"X-Forwarded-For": "198.51.100.2"})
	var lr map[string]interface{}
	if err := json.Unmarshal(rrLegit.Body.Bytes(), &lr); err != nil || lr["status"] != float64(1) {
		t.Fatalf("legitimate user behind trusted proxy was wrongly locked out: %s", rrLegit.Body.String())
	}

	// Negative quotas in NewClient must clamp to 0
	c := &file.Client{
		Id:           77,
		VerifyKey:    "vkey-neg-clamp-01",
		Status:       true,
		RateLimit:    -50,
		MaxConn:      -10,
		MaxTunnelNum: -5,
		Cnf:          &file.Config{},
		Flow:         &file.Flow{FlowLimit: -100},
	}
	if err := file.GetDb().NewClient(c); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Rate.Stop()
	if c.RateLimit != 0 || c.MaxConn != 0 || c.MaxTunnelNum != 0 || c.Flow.FlowLimit != 0 {
		t.Fatalf("expected negative quotas clamped to 0, got rate=%d conn=%d tun=%d flow=%d", c.RateLimit, c.MaxConn, c.MaxTunnelNum, c.Flow.FlowLimit)
	}
}

func TestCredentialsPreserveSpecialCharsReservedUsernameAndStoppedTaskEdit(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
`)
	loginRR := doReq(http.MethodPost, "/login/verify", url.Values{
		"username": {"admin"},
		"password": {"adminpass"},
	}, nil, nil)
	cookies := loginRR.Result().Cookies()
	pageRR := doReq(http.MethodGet, "/client/list", nil, cookies, nil)
	re := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)
	m := re.FindStringSubmatch(pageRR.Body.String())
	if len(m) != 2 {
		t.Fatal("missing csrf token")
	}
	csrf := map[string]string{"X-CSRF-Token": m[1]}

	// 1. Admin Add client must reject reserved username "user"
	rrReserved := doReq(http.MethodPost, "/client/add", url.Values{
		"web_username": {"user"},
		"remark":       {"bad"},
	}, cookies, csrf)
	if !strings.Contains(rrReserved.Body.String(), `"status": 0`) && !strings.Contains(rrReserved.Body.String(), `"status":0`) {
		t.Fatalf("expected reserved username 'user' to be rejected: %s", rrReserved.Body.String())
	}

	// 2. Client credentials containing '&' must NOT be HTML-escaped into '&amp;'
	rrAdd := doReq(http.MethodPost, "/client/add", url.Values{
		"vkey":   {"vk&123'test"},
		"u":      {"u&name"},
		"p":      {"p&ss'word"},
		"remark": {"client1"},
	}, cookies, csrf)
	if !strings.Contains(rrAdd.Body.String(), `"status": 1`) && !strings.Contains(rrAdd.Body.String(), `"status":1`) {
		t.Fatalf("client add failed: %s", rrAdd.Body.String())
	}
	var addedClient *file.Client
	file.GetDb().JsonDb.Clients.Range(func(_, v interface{}) bool {
		cl := v.(*file.Client)
		if cl.VerifyKey == "vk&123'test" {
			addedClient = cl
			return false
		}
		return true
	})
	if addedClient == nil {
		t.Fatal("client vkey with '&' was corrupted instead of preserved")
	}
	defer addedClient.Rate.Stop()
	if addedClient.Cnf.U != "u&name" || addedClient.Cnf.P != "p&ss'word" {
		t.Fatalf("basic auth creds were HTML-escaped: u=%q p=%q", addedClient.Cnf.U, addedClient.Cnf.P)
	}

	// 3. Editing a stopped tunnel (Status=false) must NOT force-start it and must preserve '&' in Password
	stoppedTask := &file.Tunnel{
		Id:       88,
		Mode:     "secret",
		Password: "old-secret-password",
		Status:   false,
		Client:   addedClient,
		Flow:     &file.Flow{},
		Target:   &file.Target{TargetStr: "127.0.0.1:8080"},
	}
	_ = file.GetDb().NewTask(stoppedTask)
	rrEdit := doReq(http.MethodPost, "/index/edit", url.Values{
		"id":        {"88"},
		"client_id": {strconv.Itoa(addedClient.Id)},
		"type":      {"secret"},
		"password":  {"new&secret'key"},
		"target":    {"127.0.0.1:9090"},
	}, cookies, csrf)
	if !strings.Contains(rrEdit.Body.String(), `"status": 1`) && !strings.Contains(rrEdit.Body.String(), `"status":1`) {
		t.Fatalf("edit stopped task failed: %s", rrEdit.Body.String())
	}
	gotTask, _ := file.GetDb().GetTask(88)
	if gotTask.Status {
		t.Fatal("editing a stopped tunnel wrongly forced Status=true")
	}
	if gotTask.Password != "new&secret'key" {
		t.Fatalf("secret password with '&' was corrupted: %q", gotTask.Password)
	}

	// 4. Login & Register pages must load bootstrap.bundle.min.js for Bootstrap 5 dropdowns
	//    (not legacy popper.min.js), and Remark containing '&' must not double-escape on edit page.
	loginPage := doReq(http.MethodGet, "/login/index", nil, nil, nil)
	if !strings.Contains(loginPage.Body.String(), "bootstrap.bundle.min.js") || strings.Contains(loginPage.Body.String(), "popper.min.js") {
		t.Fatal("login page must load bootstrap.bundle.min.js and not legacy popper.min.js")
	}
	if !strings.Contains(loginPage.Body.String(), `data-bs-toggle="dropdown"`) {
		t.Fatal("login page missing Bootstrap 5 data-bs-toggle=\"dropdown\"")
	}
	regPage := doReq(http.MethodGet, "/login/register", nil, nil, nil)
	if !strings.Contains(regPage.Body.String(), "bootstrap.bundle.min.js") || strings.Contains(regPage.Body.String(), "popper.min.js") {
		t.Fatal("register page must load bootstrap.bundle.min.js and not legacy popper.min.js")
	}
	if !strings.Contains(regPage.Body.String(), `data-bs-toggle="dropdown"`) {
		t.Fatal("register page missing Bootstrap 5 data-bs-toggle=\"dropdown\"")
	}
	_ = doReq(http.MethodPost, "/client/edit", url.Values{
		"id":     {strconv.Itoa(addedClient.Id)},
		"remark": {"Ops & Dev <Team>"},
	}, cookies, csrf)
	if cGot, _ := file.GetDb().GetClient(addedClient.Id); cGot.Remark != "Ops & Dev <Team>" {
		t.Fatalf("expected raw remark stored without pre-escaping, got %q", cGot.Remark)
	}
	editPage := doReq(http.MethodGet, "/client/edit?id="+strconv.Itoa(addedClient.Id), nil, cookies, nil)
	if strings.Contains(editPage.Body.String(), "&amp;amp;") {
		t.Fatalf("detected double-escaped HTML entity in client edit view")
	}
	dashPage := doReq(http.MethodGet, "/index/index", nil, cookies, nil)
	if strings.Contains(dashPage.Body.String(), `langtag="word-"`) {
		t.Fatalf("dashboard rendered broken empty langtag word-")
	}

	// 5. Reject invalid server_ip and invalid host scheme
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
allow_multi_ip = true
`)
	cVal := &file.Client{Id: 30, VerifyKey: "vkey-val-30", Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = file.GetDb().NewClient(cVal)
	defer cVal.Rate.Stop()
	lRR := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"adminpass"}}, nil, nil)
	cAdmin := lRR.Result().Cookies()
	pRR := doReq(http.MethodGet, "/client/list", nil, cAdmin, nil)
	mTok := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(pRR.Body.String())
	csrfAdmin := map[string]string{"X-CSRF-Token": mTok[1]}

	badIPRR := doReq(http.MethodPost, "/index/add", url.Values{
		"client_id": {"30"},
		"type":      {"tcp"},
		"port":      {"25001"},
		"server_ip": {"not-an-ip"},
		"target":    {"127.0.0.1:80"},
	}, cAdmin, csrfAdmin)
	if !strings.Contains(badIPRR.Body.String(), `"status": 0`) && !strings.Contains(badIPRR.Body.String(), `"status":0`) {
		t.Fatalf("expected invalid server_ip to be rejected: %s", badIPRR.Body.String())
	}

	badSchemeRR := doReq(http.MethodPost, "/index/addhost", url.Values{
		"client_id": {"30"},
		"host":      {"scheme.example.com"},
		"scheme":    {"ftp"},
		"target":    {"127.0.0.1:80"},
	}, cAdmin, csrfAdmin)
	if !strings.Contains(badSchemeRR.Body.String(), `"status": 0`) && !strings.Contains(badSchemeRR.Body.String(), `"status":0`) {
		t.Fatalf("expected invalid scheme 'ftp' to be rejected: %s", badSchemeRR.Body.String())
	}

	// 6. Oversized X-NPS-Nonce (>128 chars) must be rejected cleanly
	setupTestWebApp(t, `
appname = nps
runmode = dev
auth_key = hmac_nonce_cap_secret
`)
	longNonce := strings.Repeat("n", 200)
	tsNow := strconv.FormatInt(time.Now().Unix(), 10)
	sigLong := crypt.HmacSha256("hmac_nonce_cap_secret", tsNow+"\n"+longNonce+"\nPOST\n/client/list")
	rrLong := doReq(http.MethodPost, "/client/list", url.Values{"offset": {"0"}, "limit": {"10"}}, nil, map[string]string{
		"X-NPS-Signature": sigLong,
		"X-NPS-Timestamp": tsNow,
		"X-NPS-Nonce":     longNonce,
	})
	if rrLong.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on oversized X-NPS-Nonce, got %d", rrLong.Code)
	}
}

func TestRoutersInitBeforeSessionConfigDoesNotPanicOnDashboard(t *testing.T) {
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "conf")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatalf("mkdir conf: %v", err)
	}
	confPath := filepath.Join(confDir, "nps.conf")
	if err := os.WriteFile(confPath, []byte("appname = nps\nrunmode = dev\nweb_username = admin\nweb_password = adminpass\n"), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}

	// Reproduce exact cmd/nps/nps.go startup sequence: SessionOn starts FALSE before routers.Init()!
	beego.BConfig.WebConfig.Session.SessionOn = false
	beego.BConfig.CopyRequestBody = false
	wd, _ := os.Getwd()
	viewsPath := filepath.Clean(filepath.Join(wd, "..", "views"))
	beego.SetViewsPath(viewsPath)
	_ = beego.AddViewPath(viewsPath)

	beego.BeeApp = beego.NewHttpSever()
	routers.Init()
	beego.BeeApp.Handlers.Init()
	var err error
	beego.GlobalSessions, err = session.NewManager("memory", &session.ManagerConfig{
		CookieName:      beego.BConfig.WebConfig.Session.SessionName,
		EnableSetCookie: true,
		Gclifetime:      3600,
	})
	if err != nil {
		t.Fatalf("session.NewManager: %v", err)
	}
	file.InitDbForTest(tmp)

	loginRR := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"adminpass"}}, nil, nil)
	if loginRR.Code != http.StatusOK || !strings.Contains(loginRR.Body.String(), `"status":1`) && !strings.Contains(loginRR.Body.String(), `"status": 1`) {
		t.Fatalf("login failed: %d %s", loginRR.Code, loginRR.Body.String())
	}
	cookies := loginRR.Result().Cookies()

	// Previously GET /index/index panicked with nil pointer dereference in base.go:181!
	dashRR := doReq(http.MethodGet, "/index/index", nil, cookies, nil)
	if dashRR.Code != http.StatusOK || !strings.Contains(dashRR.Body.String(), "csrf-token") {
		t.Fatalf("expected 200 dashboard after login, got %d: %s", dashRR.Code, dashRR.Body.String())
	}

	// Logout should also work cleanly without nil CruSession panic
	outRR := doReq(http.MethodGet, "/login/out", nil, cookies, nil)
	if outRR.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect on /login/out, got %d", outRR.Code)
	}
}

func TestWebUIChartsTablesVersionAndStaticAssets(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
`)

	loginRR := doReq(http.MethodPost, "/login/verify", url.Values{
		"username": {"admin"},
		"password": {"adminpass"},
	}, nil, nil)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d", loginRR.Code)
	}
	cookies := loginRR.Result().Cookies()

	// 1. Dashboard shows Server version prominently and initializes CSRF/window.nps before </body>
	dashRR := doReq(http.MethodGet, "/index/index", nil, cookies, nil)
	if dashRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on /index/index, got %d", dashRR.Code)
	}
	dashBody := dashRR.Body.String()
	expectedVer := "v" + version.VERSION
	if !strings.Contains(dashBody, expectedVer) {
		t.Fatalf("expected dashboard HTML to contain version %q", expectedVer)
	}
	if strings.Contains(dashBody, "<no value>") {
		t.Fatalf("dashboard HTML contains unresolved <no value> template placeholder")
	}
	ajaxIdx := strings.Index(dashBody, "$.ajaxSetup")
	headEndIdx := strings.Index(dashBody, "</head>")
	if ajaxIdx < 0 || headEndIdx < 0 || ajaxIdx > headEndIdx {
		t.Fatalf("expected $.ajaxSetup in <head> before </head> so inline table scripts carry CSRF headers (ajax=%d, headEnd=%d)", ajaxIdx, headEndIdx)
	}

	// 2. Table pages keep escape: true for row XSS protection while setting escapeTitle: false
	//    so bootstrap-table >=1.20 renders <span langtag="..."> column headers as HTML.
	for _, path := range []string{"/client/list", "/index/hostlist", "/index/tcp"} {
		rr := doReq(http.MethodGet, path, nil, cookies, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", path, rr.Code)
		}
		body := rr.Body.String()
		if !strings.Contains(body, "escape: true") {
			t.Fatalf("%s missing escape: true", path)
		}
		if !strings.Contains(body, "escapeTitle: false") {
			t.Fatalf("%s missing escapeTitle: false (column header langtag spans will escape literally)", path)
		}
		tableIdx := strings.Index(body, ".bootstrapTable(")
		setupIdx := strings.Index(body, "$.ajaxSetup")
		if setupIdx < 0 || tableIdx < 0 || setupIdx > tableIdx {
			t.Fatalf("%s initializes bootstrapTable before $.ajaxSetup (setup=%d, table=%d)", path, setupIdx, tableIdx)
		}
	}

	// 3. Static JS/CSS regression checks: setchartlang type check and offline-clean style.css
	langJSBytes, err := os.ReadFile(filepath.Join("..", "static", "js", "language.js"))
	if err != nil {
		t.Fatalf("read language.js: %v", err)
	}
	langJS := string(langJSBytes)
	if strings.Contains(langJS, "== 'chartobj'") {
		t.Fatalf("language.js still contains broken $.type(langobj) == 'chartobj' check")
	}
	if !strings.Contains(langJS, "$.type (chartobj) == 'undefined'") {
		t.Fatalf("language.js missing undefined guard in setchartlang")
	}

	styleCSSBytes, err := os.ReadFile(filepath.Join("..", "static", "css", "style.css"))
	if err != nil {
		t.Fatalf("read style.css: %v", err)
	}
	if strings.Contains(string(styleCSSBytes), "fonts.googleapis.com") {
		t.Fatalf("style.css still imports external fonts.googleapis.com blocked by CSP")
	}
}

func TestEditMissingIDsNoPanicWhitespaceUsernameReassignQuotaAndLocationNorm(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
`)
	loginRR := doReq(http.MethodPost, "/login/verify", url.Values{
		"username": {"admin"},
		"password": {"adminpass"},
	}, nil, nil)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d", loginRR.Code)
	}
	cookies := loginRR.Result().Cookies()
	pageRR := doReq(http.MethodGet, "/client/list", nil, cookies, nil)
	re := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)
	m := re.FindStringSubmatch(pageRR.Body.String())
	if len(m) != 2 {
		t.Fatal("missing csrf token")
	}
	csrf := map[string]string{"X-CSRF-Token": m[1]}

	// 1. Missing IDs on GET /client/edit, /index/edit, /index/edithost must NOT panic
	for _, missingURL := range []string{"/client/edit?id=99999", "/index/edit?id=99999", "/index/edithost?id=99999"} {
		rr := doReq(http.MethodGet, missingURL, nil, cookies, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected clean error page on %s, got %d", missingURL, rr.Code)
		}
	}

	// 2. Whitespace-only web_username must be rejected
	rrWS := doReq(http.MethodPost, "/client/add", url.Values{
		"web_username": {"   "},
		"remark":       {"ws-user"},
	}, cookies, csrf)
	if !strings.Contains(rrWS.Body.String(), `"status": 0`) && !strings.Contains(rrWS.Body.String(), `"status":0`) {
		t.Fatalf("expected whitespace-only web_username to be rejected, got: %s", rrWS.Body.String())
	}

	// 3. Reassigning a tunnel via /index/edit must enforce target client's MaxTunnelNum
	db := file.GetDb()
	srcCli := &file.Client{Id: 101, VerifyKey: "vk-edit-src-101", Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	dstCli := &file.Client{Id: 102, VerifyKey: "vk-edit-dst-102", Status: true, MaxTunnelNum: 1, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = db.NewClient(srcCli)
	_ = db.NewClient(dstCli)
	defer func() {
		_ = db.DelClient(101)
		_ = db.DelClient(102)
	}()
	_ = db.NewTask(&file.Tunnel{Id: 201, Mode: "secret", Password: "sec-dst-existing", Client: dstCli, Target: &file.Target{TargetStr: "127.0.0.1:22"}})
	_ = db.NewTask(&file.Tunnel{Id: 202, Mode: "secret", Password: "sec-src-moving", Client: srcCli, Target: &file.Target{TargetStr: "127.0.0.1:22"}})

	rrQuota := doReq(http.MethodPost, "/index/edit", url.Values{
		"id":        {"202"},
		"type":      {"secret"},
		"client_id": {"102"},
		"password":  {"sec-src-moving"},
		"target":    {"127.0.0.1:22"},
	}, cookies, csrf)
	if !strings.Contains(rrQuota.Body.String(), "exceeds the limit") {
		t.Fatalf("expected MaxTunnelNum enforcement when reassigning tunnel to full client, got: %s", rrQuota.Body.String())
	}

	// 4. /index/addhost normalizes location ("api/" -> "/api") and detects duplicate ("api")
	rrHost1 := doReq(http.MethodPost, "/index/addhost", url.Values{
		"client_id": {"101"},
		"host":      {"norm-ui.example.com"},
		"location":  {"api/"},
		"target":    {"127.0.0.1:8080"},
	}, cookies, csrf)
	if !strings.Contains(rrHost1.Body.String(), `"status": 1`) && !strings.Contains(rrHost1.Body.String(), `"status":1`) {
		t.Fatalf("addhost failed: %s", rrHost1.Body.String())
	}
	rrHostDup := doReq(http.MethodPost, "/index/addhost", url.Values{
		"client_id": {"101"},
		"host":      {"norm-ui.example.com"},
		"location":  {"api"},
		"target":    {"127.0.0.1:8080"},
	}, cookies, csrf)
	if !strings.Contains(rrHostDup.Body.String(), `"status": 0`) && !strings.Contains(rrHostDup.Body.String(), `"status":0`) {
		t.Fatalf("expected normalized location conflict on second addhost, got: %s", rrHostDup.Body.String())
	}
}

func TestMandatoryHTTPSEnforcementAndTrustedProxy(t *testing.T) {
	// 1. Direct TLS mode (web_open_ssl=true or unset) rejects unencrypted login/API and redirects GET to https://
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
web_open_ssl = true
`)
	// 1. Direct TLS mode with default web_host=a.o.com rejects arbitrary domain Host redirect (426) while redirecting IP/localhost (307)
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
web_open_ssl = true
web_host = a.o.com
`)
	evilDefault := doPlainHTTPReq(http.MethodGet, "http://evil.attacker.com:8080/login/index", nil, nil, nil, "198.51.100.10:3999")
	if evilDefault.Code != http.StatusUpgradeRequired || evilDefault.Header().Get("Location") != "" {
		t.Fatalf("expected 426 without Location on unconfigured Host redirect under sample web_host=a.o.com, got %d loc=%q", evilDefault.Code, evilDefault.Header().Get("Location"))
	}
	getLogin := doPlainHTTPReq(http.MethodGet, "http://198.51.100.1:8080/login/index", nil, nil, nil, "198.51.100.10:4000")
	if getLogin.Code != http.StatusTemporaryRedirect || getLogin.Header().Get("Location") != "https://198.51.100.1:8080/login/index" {
		t.Fatalf("expected 307 redirect to https:// on plain HTTP IP GET, got %d loc=%q", getLogin.Code, getLogin.Header().Get("Location"))
	}

	// 1b. When web_host is customized, unknown Host header must NOT produce an open redirect (M1)
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
web_open_ssl = true
web_host = panel.example.com
`)
	evilRedirect := doPlainHTTPReq(http.MethodGet, "http://evil.attacker.com:8080/login/index", nil, nil, nil, "198.51.100.10:4005")
	if evilRedirect.Code != http.StatusUpgradeRequired || evilRedirect.Header().Get("Location") != "" {
		t.Fatalf("expected 426 without Location on spoofed Host redirect, got %d loc=%q", evilRedirect.Code, evilRedirect.Header().Get("Location"))
	}
	goodRedirect := doPlainHTTPReq(http.MethodGet, "http://panel.example.com:8080/login/index", nil, nil, nil, "198.51.100.10:4006")
	if goodRedirect.Code != http.StatusTemporaryRedirect || goodRedirect.Header().Get("Location") != "https://panel.example.com:8080/login/index" {
		t.Fatalf("expected 307 redirect for configured web_host, got %d loc=%q", goodRedirect.Code, goodRedirect.Header().Get("Location"))
	}

	postLogin := doPlainHTTPReq(http.MethodPost, "http://nps.example.com:8080/login/verify", url.Values{
		"username": {"admin"},
		"password": {"adminpass"},
	}, nil, nil, "198.51.100.10:4001")
	if postLogin.Code != http.StatusUpgradeRequired || len(postLogin.Result().Cookies()) > 0 {
		t.Fatalf("expected 426 and no session cookie on plain HTTP POST /login/verify, got %d cookies=%v body=%s", postLogin.Code, postLogin.Result().Cookies(), postLogin.Body.String())
	}

	postAuthKey := doPlainHTTPReq(http.MethodPost, "/auth/getauthkey", nil, nil, nil, "198.51.100.10:4002")
	if postAuthKey.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 on plain HTTP POST /auth/getauthkey, got %d", postAuthKey.Code)
	}

	httpsLogin := doReq(http.MethodGet, "/login/index", nil, nil, nil)
	if httpsLogin.Code != http.StatusOK || httpsLogin.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("expected 200 with HSTS header over HTTPS, got %d", httpsLogin.Code)
	}

	// 2. Trusted reverse-proxy mode (web_open_ssl=false + trusted_proxies)
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
web_open_ssl = false
trusted_proxies = 10.0.0.0/8
`)
	// Untrusted client spoofing X-Forwarded-Proto: https must be rejected
	spoofed := doPlainHTTPReq(http.MethodGet, "/login/index", nil, nil, map[string]string{
		"X-Forwarded-Proto": "https",
	}, "198.51.100.55:9000")
	if spoofed.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 for untrusted peer spoofing X-Forwarded-Proto: https, got %d", spoofed.Code)
	}

	// Trusted proxy WITHOUT X-Forwarded-Proto: https must be rejected (no plain HTTP)
	proxyPlain := doPlainHTTPReq(http.MethodPost, "/login/verify", url.Values{
		"username": {"admin"},
		"password": {"adminpass"},
	}, nil, map[string]string{
		"X-Forwarded-Proto": "http",
	}, "10.0.0.5:9001")
	if proxyPlain.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 when trusted proxy forwards plain HTTP, got %d", proxyPlain.Code)
	}

	// Trusted proxy WITH X-Forwarded-Proto: https succeeds
	proxyHTTPS := doPlainHTTPReq(http.MethodPost, "/login/verify", url.Values{
		"username": {"admin"},
		"password": {"adminpass"},
	}, nil, map[string]string{
		"X-Forwarded-Proto": "https",
	}, "10.0.0.5:9002")
	if proxyHTTPS.Code != http.StatusOK || !strings.Contains(proxyHTTPS.Body.String(), `"status":1`) && !strings.Contains(proxyHTTPS.Body.String(), `"status": 1`) {
		t.Fatalf("expected 200 login via trusted HTTPS reverse proxy, got %d %s", proxyHTTPS.Code, proxyHTTPS.Body.String())
	}
}

func TestAdminChangePasswordAndPersistence(t *testing.T) {
	tmp := setupTestWebApp(t, `# NPS Server Config
appname = nps
runmode = dev
web_username = admin
web_password = oldpass123
allow_user_login = true
auth_key = api_secret_change_pass
`)
	confPath := filepath.Join(tmp, "conf", "nps.conf")

	// Non-admin user must be forbidden from /index/changepassword
	aliceHash, _ := crypt.HashPassword("alicepass1")
	alice := &file.Client{Id: 10, VerifyKey: "vk-cp-10", Status: true, WebUserName: "alice", WebPassword: aliceHash, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = file.GetDb().NewClient(alice)
	defer alice.Rate.Stop()

	aliceLogin := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"alice"}, "password": {"alicepass1"}}, nil, nil)
	aliceCookies := aliceLogin.Result().Cookies()
	alicePage := doReq(http.MethodGet, "/index/index", nil, aliceCookies, nil)
	mAlice := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(alicePage.Body.String())
	aliceCSRF := map[string]string{"X-CSRF-Token": mAlice[1]}

	if rr := doReq(http.MethodGet, "/index/changepassword", nil, aliceCookies, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin GET /index/changepassword, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "/index/changepassword", url.Values{
		"old_password":     {"oldpass123"},
		"new_password":     {"pwned123"},
		"confirm_password": {"pwned123"},
	}, aliceCookies, aliceCSRF); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin POST /index/changepassword, got %d", rr.Code)
	}

	// API key caller must NOT be allowed to change web admin password
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	apiNonce := "nonce-cp-block-1"
	cpForm := url.Values{
		"old_password":     {"oldpass123"},
		"new_password":     {"pwned123"},
		"confirm_password": {"pwned123"},
	}
	cpSum := sha256.Sum256([]byte(cpForm.Encode()))
	cpBodyHex := hex.EncodeToString(cpSum[:])
	apiSig := crypt.HmacSha256("api_secret_change_pass", ts+"\n"+apiNonce+"\nPOST\n/index/changepassword\n"+cpBodyHex)
	if rr := doReq(http.MethodPost, "/index/changepassword", cpForm, nil, map[string]string{
		"X-NPS-Signature":   apiSig,
		"X-NPS-Timestamp":   ts,
		"X-NPS-Nonce":       apiNonce,
		"X-NPS-Body-SHA256": cpBodyHex,
	}); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for API-authed POST /index/changepassword, got %d", rr.Code)
	}

	// Admin logs in on two separate sessions (M5: changing password must invalidate ALL other admin sessions)
	adminLogin := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"oldpass123"}}, nil, nil)
	adminCookies := adminLogin.Result().Cookies()
	adminLogin2 := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"oldpass123"}}, nil, nil)
	adminCookies2 := adminLogin2.Result().Cookies()
	cpPage := doReq(http.MethodGet, "/index/changepassword", nil, adminCookies, nil)
	if cpPage.Code != http.StatusOK || !strings.Contains(cpPage.Body.String(), "/index/changepassword") {
		t.Fatalf("expected 200 on admin GET /index/changepassword, got %d", cpPage.Code)
	}
	mAdmin := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(cpPage.Body.String())
	adminCSRF := map[string]string{"X-CSRF-Token": mAdmin[1]}

	// Wrong current password rejected
	wrongOld := doReq(http.MethodPost, "/index/changepassword", url.Values{
		"old_password":     {"wrongpass"},
		"new_password":     {"newStrong!99"},
		"confirm_password": {"newStrong!99"},
	}, adminCookies, adminCSRF)
	if !strings.Contains(wrongOld.Body.String(), "incorrect") {
		t.Fatalf("expected current password error, got %s", wrongOld.Body.String())
	}

	// Short password rejected
	shortNew := doReq(http.MethodPost, "/index/changepassword", url.Values{
		"old_password":     {"oldpass123"},
		"new_password":     {"12345"},
		"confirm_password": {"12345"},
	}, adminCookies, adminCSRF)
	if !strings.Contains(shortNew.Body.String(), "at least 6") {
		t.Fatalf("expected minimum password length rejection, got %s", shortNew.Body.String())
	}

	// Valid change succeeds, writes bcrypt hash to nps.conf while preserving comments, and destroys old session
	okResp := doReq(http.MethodPost, "/index/changepassword", url.Values{
		"old_password":     {"oldpass123"},
		"new_password":     {"NewStrongPass!2026"},
		"confirm_password": {"NewStrongPass!2026"},
	}, adminCookies, adminCSRF)
	if !strings.Contains(okResp.Body.String(), `"status": 1`) && !strings.Contains(okResp.Body.String(), `"status":1`) {
		t.Fatalf("expected change password success, got %s", okResp.Body.String())
	}

	savedBytes, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read nps.conf: %v", err)
	}
	savedConf := string(savedBytes)
	if !strings.Contains(savedConf, "# NPS Server Config") || strings.Contains(savedConf, "NewStrongPass!2026") || !strings.Contains(savedConf, "web_password=$2a$") && !strings.Contains(savedConf, "web_password=$2b$") {
		t.Fatalf("unexpected saved nps.conf content:\n%s", savedConf)
	}

	// Both the current and any other pre-existing admin sessions must be invalidated
	if afterRR := doReq(http.MethodGet, "/index/index", nil, adminCookies, nil); afterRR.Code != http.StatusFound {
		t.Fatalf("expected old session invalidated after password change (302), got %d", afterRR.Code)
	}
	if otherRR := doReq(http.MethodGet, "/index/index", nil, adminCookies2, nil); otherRR.Code != http.StatusFound {
		t.Fatalf("expected secondary admin session invalidated after password change (302), got %d", otherRR.Code)
	}
	// Old password fails; new password logs in cleanly
	oldLogin := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"oldpass123"}}, nil, nil)
	if !strings.Contains(oldLogin.Body.String(), `"status":0`) && !strings.Contains(oldLogin.Body.String(), `"status": 0`) {
		t.Fatalf("old password should fail after change: %s", oldLogin.Body.String())
	}
	newLogin := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"NewStrongPass!2026"}}, nil, nil)
	if !strings.Contains(newLogin.Body.String(), `"status":1`) && !strings.Contains(newLogin.Body.String(), `"status": 1`) {
		t.Fatalf("new password login failed: %s", newLogin.Body.String())
	}
}

func TestDynamicSystemInfoEndpoint(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
allow_user_login = true
`)
	aliceHash, _ := crypt.HashPassword("alicepass1")
	alice := &file.Client{Id: 12, VerifyKey: "vk-sys-12", Status: true, WebUserName: "alice", WebPassword: aliceHash, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = file.GetDb().NewClient(alice)
	defer alice.Rate.Stop()

	// Unauthenticated AJAX request gets 401
	unauth := doReq(http.MethodGet, "/index/systeminfo", nil, nil, map[string]string{"X-Requested-With": "XMLHttpRequest"})
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /index/systeminfo, got %d", unauth.Code)
	}

	// Admin gets live system metrics JSON
	adminLogin := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"adminpass"}}, nil, nil)
	adminCookies := adminLogin.Result().Cookies()
	sysRR := doReq(http.MethodGet, "/index/systeminfo", nil, adminCookies, nil)
	if sysRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin /index/systeminfo, got %d", sysRR.Code)
	}
	var sysPayload map[string]interface{}
	if err := json.Unmarshal(sysRR.Body.Bytes(), &sysPayload); err != nil {
		t.Fatalf("invalid systeminfo JSON: %v", err)
	}
	for _, key := range []string{"version", "cpu", "virtual_mem", "load", "tcp", "udp", "io_send", "io_recv", "sys1", "sys10"} {
		if _, ok := sysPayload[key]; !ok {
			t.Fatalf("systeminfo response missing %q", key)
		}
	}

	// Non-admin user gets scoped dashboard metrics without host load/CPU leakage
	aliceLogin := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"alice"}, "password": {"alicepass1"}}, nil, nil)
	aliceCookies := aliceLogin.Result().Cookies()
	aliceSys := doReq(http.MethodGet, "/index/systeminfo", nil, aliceCookies, nil)
	if aliceSys.Code != http.StatusOK {
		t.Fatalf("expected 200 on user /index/systeminfo, got %d", aliceSys.Code)
	}
	var userPayload map[string]interface{}
	if err := json.Unmarshal(aliceSys.Body.Bytes(), &userPayload); err != nil {
		t.Fatalf("invalid user systeminfo JSON: %v", err)
	}
	if userPayload["load"] != "{}" || userPayload["clientCount"] != float64(1) {
		t.Fatalf("unexpected non-admin systeminfo payload: %v", userPayload)
	}
}

func TestAPIAuthBruteForceThrottleAndEditUsernameEnumGuard(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
auth_key = real_secret_api_key
allow_user_login = true
allow_user_change_username = false
`)
	// 1. Repeated invalid API auth attempts must trigger 429 Too Many Requests (M6)
	var got429 bool
	for i := 0; i < 25; i++ {
		rr := doReqWithTLS(http.MethodPost, "/client/list", url.Values{
			"auth_key":  {"00000000000000000000000000000000"},
			"timestamp": {strconv.FormatInt(time.Now().Unix(), 10)},
		}, nil, nil, true, "198.51.100.88:5000")
		if rr.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected HTTP 429 rate limit on repeated invalid API auth attempts")
	}

	// 2. Non-admin editing self with allow_user_change_username=false must NOT enumerate other usernames (L2)
	u1Hash, _ := crypt.HashPassword("pass1111")
	u2Hash, _ := crypt.HashPassword("pass2222")
	u1 := &file.Client{Id: 31, VerifyKey: "vk-enum-31", Status: true, WebUserName: "userone", WebPassword: u1Hash, Cnf: &file.Config{}, Flow: &file.Flow{}}
	u2 := &file.Client{Id: 32, VerifyKey: "vk-enum-32", Status: true, WebUserName: "usertwo", WebPassword: u2Hash, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = file.GetDb().NewClient(u1)
	_ = file.GetDb().NewClient(u2)
	defer func() {
		_ = file.GetDb().DelClient(31)
		_ = file.GetDb().DelClient(32)
	}()

	l1 := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"userone"}, "password": {"pass1111"}}, nil, nil)
	c1 := l1.Result().Cookies()
	p1 := doReq(http.MethodGet, "/client/list", nil, c1, nil)
	m1 := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(p1.Body.String())
	csrf1 := map[string]string{"X-CSRF-Token": m1[1]}

	editRR := doReq(http.MethodPost, "/client/edit", url.Values{
		"id":           {"31"},
		"web_username": {"usertwo"},
		"remark":       {"ok"},
	}, c1, csrf1)
	if strings.Contains(editRR.Body.String(), "duplicate") {
		t.Fatalf("username enumeration leaked duplicate error when allow_user_change_username=false: %s", editRR.Body.String())
	}
	if gotU1, _ := file.GetDb().GetClient(31); gotU1.WebUserName != "userone" {
		t.Fatalf("expected userone username unchanged, got %q", gotU1.WebUserName)
	}
}

func TestGETDestructiveCSRFBypassBlockedAndClientSessionInvalidation(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
allow_user_login = true
`)
	db := file.GetDb()
	bobHash, _ := crypt.HashPassword("bobpass12")
	carolHash, _ := crypt.HashPassword("carolpass12")
	daveHash, _ := crypt.HashPassword("davepass12")
	bob := &file.Client{Id: 51, VerifyKey: "vk-sess-51", Status: true, WebUserName: "bob", WebPassword: bobHash, Cnf: &file.Config{}, Flow: &file.Flow{}}
	carol := &file.Client{Id: 52, VerifyKey: "vk-sess-52", Status: true, WebUserName: "carol", WebPassword: carolHash, Cnf: &file.Config{}, Flow: &file.Flow{}}
	dave := &file.Client{Id: 53, VerifyKey: "vk-sess-53", Status: true, WebUserName: "dave", WebPassword: daveHash, Cnf: &file.Config{}, Flow: &file.Flow{}}
	_ = db.NewClient(bob)
	_ = db.NewClient(carol)
	_ = db.NewClient(dave)
	defer func() {
		_ = db.DelClient(51)
		_ = db.DelClient(52)
		_ = db.DelClient(53)
	}()
	_ = db.NewTask(&file.Tunnel{Id: 501, Mode: "secret", Password: "sec-bob-501", Status: false, Client: bob, Target: &file.Target{TargetStr: "127.0.0.1:22"}})
	_ = db.NewHost(&file.Host{Id: 502, Host: "bob502.example.com", Scheme: "all", Location: "/", Client: bob, Target: &file.Target{TargetStr: "127.0.0.1:80"}})

	adminLogin := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"adminpass"}}, nil, nil)
	adminCookies := adminLogin.Result().Cookies()
	adminPage := doReq(http.MethodGet, "/client/list", nil, adminCookies, nil)
	m := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(adminPage.Body.String())
	adminCSRF := map[string]string{"X-CSRF-Token": m[1]}

	// 1. GET requests to state-changing endpoints must return 405 and NOT mutate state (Finding #1)
	for _, getPath := range []string{
		"/client/del?id=51",
		"/client/changestatus?id=51&status=0",
		"/index/stop?id=501",
		"/index/del?id=501",
		"/index/start?id=501",
		"/index/delhost?id=502",
	} {
		rr := doReq(http.MethodGet, getPath, nil, adminCookies, nil)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 on GET %s, got %d", getPath, rr.Code)
		}
	}
	if c, err := db.GetClient(51); err != nil || !c.Status {
		t.Fatalf("GET CSRF bypass mutated client 51: %+v (%v)", c, err)
	}
	if _, err := db.GetTask(501); err != nil {
		t.Fatalf("GET /index/del deleted tunnel 501!")
	}
	if _, err := db.GetHostById(502); err != nil {
		t.Fatalf("GET /index/delhost deleted host 502!")
	}

	// 2. Disabling, password-resetting, or deleting a non-admin client invalidates its active session immediately (Finding #2)
	bobCookies := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"bob"}, "password": {"bobpass12"}}, nil, nil).Result().Cookies()
	carolCookies := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"carol"}, "password": {"carolpass12"}}, nil, nil).Result().Cookies()
	daveCookies := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"dave"}, "password": {"davepass12"}}, nil, nil).Result().Cookies()

	if rr := doReq(http.MethodGet, "/index/index", nil, bobCookies, nil); rr.Code != http.StatusOK {
		t.Fatalf("bob initial dashboard expected 200, got %d", rr.Code)
	}
	// Disable bob via POST
	_ = doReq(http.MethodPost, "/client/changestatus", url.Values{"id": {"51"}, "status": {"0"}}, adminCookies, adminCSRF)
	if rr := doReq(http.MethodGet, "/index/index", nil, bobCookies, nil); rr.Code != http.StatusFound {
		t.Fatalf("disabled bob session must be invalidated (302), got %d", rr.Code)
	}

	// Change carol's password via POST
	_ = doReq(http.MethodPost, "/client/edit", url.Values{"id": {"52"}, "web_password": {"newcarolpass99"}}, adminCookies, adminCSRF)
	if rr := doReq(http.MethodGet, "/index/index", nil, carolCookies, nil); rr.Code != http.StatusFound {
		t.Fatalf("password-reset carol session must be invalidated (302), got %d", rr.Code)
	}

	// Delete dave via POST
	_ = doReq(http.MethodPost, "/client/del", url.Values{"id": {"53"}}, adminCookies, adminCSRF)
	if rr := doReq(http.MethodGet, "/index/index", nil, daveCookies, nil); rr.Code != http.StatusFound {
		t.Fatalf("deleted dave session must be invalidated (302), got %d", rr.Code)
	}
}

func TestLocalProxyAdminOnlyHMACQueryBodyAesGcmAndRegistrationQuotas(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
allow_user_login = true
allow_user_register = true
allow_local_proxy = true
auth_key = hmac_query_body_secret
auth_crypt_key = customgcmkey123456789012
`)
	db := file.GetDb()
	userHash, _ := crypt.HashPassword("userpass123")
	u := &file.Client{
		Id:           61,
		VerifyKey:    "vk-lp-user-61",
		Status:       true,
		WebUserName:  "lpuser",
		WebPassword:  userHash,
		MaxTunnelNum: 2,
		Cnf:          &file.Config{},
		Flow:         &file.Flow{},
	}
	_ = db.NewClient(u)
	defer func() { _ = db.DelClient(u.Id) }()

	uCookies := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"lpuser"}, "password": {"userpass123"}}, nil, nil).Result().Cookies()
	uPage := doReq(http.MethodGet, "/client/list", nil, uCookies, nil)
	m := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(uPage.Body.String())
	if len(m) != 2 {
		t.Fatal("missing csrf token")
	}
	uCSRF := map[string]string{"X-CSRF-Token": m[1]}

	// 1. Non-admin cannot set local_proxy=1 on Add, Edit, AddHost, or EditHost
	if rr := doReq(http.MethodPost, "/index/add", url.Values{
		"type":        {"secret"},
		"password":    {"lp-test-sec"},
		"local_proxy": {"1"},
		"target":      {"127.0.0.1:80"},
	}, uCookies, uCSRF); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin local_proxy=1 on /index/add, got %d", rr.Code)
	}
	_ = db.NewTask(&file.Tunnel{Id: 601, Mode: "secret", Password: "lp-existing-sec", Client: u, Target: &file.Target{TargetStr: "127.0.0.1:80"}})
	if rr := doReq(http.MethodPost, "/index/edit", url.Values{
		"id":          {"601"},
		"type":        {"secret"},
		"password":    {"lp-existing-sec"},
		"local_proxy": {"true"},
		"target":      {"127.0.0.1:80"},
	}, uCookies, uCSRF); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin local_proxy=true on /index/edit, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "/index/addhost", url.Values{
		"host":        {"lp1.example.com"},
		"scheme":      {"all"},
		"local_proxy": {"1"},
		"target":      {"127.0.0.1:80"},
	}, uCookies, uCSRF); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin local_proxy=1 on /index/addhost, got %d", rr.Code)
	}
	_ = db.NewHost(&file.Host{Id: 602, Host: "lp2.example.com", Scheme: "all", Client: u, Target: &file.Target{TargetStr: "127.0.0.1:80"}})
	if rr := doReq(http.MethodPost, "/index/edithost", url.Values{
		"id":          {"602"},
		"host":        {"lp2.example.com"},
		"scheme":      {"all"},
		"local_proxy": {"1"},
		"target":      {"127.0.0.1:80"},
	}, uCookies, uCSRF); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin local_proxy=1 on /index/edithost, got %d", rr.Code)
	}

	// Combined tunnel+host quota (MaxTunnelNum=2, currently 1 tunnel + 1 host = 2) blocks 2nd host
	rrHostLimit := doReq(http.MethodPost, "/index/addhost", url.Values{
		"host":   {"lp3.example.com"},
		"scheme": {"all"},
		"target": {"127.0.0.1:80"},
	}, uCookies, uCSRF)
	if !strings.Contains(rrHostLimit.Body.String(), "exceeds the limit") {
		t.Fatalf("expected MaxTunnelNum to constrain hosts too, got: %s", rrHostLimit.Body.String())
	}

	// 2. HMAC query-string binding & mandatory X-NPS-Body-SHA256 for non-empty bodies
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	qSigNoQuery := crypt.HmacSha256("hmac_query_body_secret", ts+"\nq-nonce-1\nGET\n/client/list")
	if rr := doReq(http.MethodGet, "/client/list?search=lp", nil, nil, map[string]string{
		"X-NPS-Signature": qSigNoQuery,
		"X-NPS-Timestamp": ts,
		"X-NPS-Nonce":     "q-nonce-1",
	}); rr.Code != http.StatusFound {
		t.Fatalf("expected HMAC signature omitting query string to fail (302 login redirect), got %d", rr.Code)
	}
	qSigWithQuery := crypt.HmacSha256("hmac_query_body_secret", ts+"\nq-nonce-2\nGET\n/client/list?search=lp")
	if rr := doReq(http.MethodGet, "/client/list?search=lp", nil, nil, map[string]string{
		"X-NPS-Signature": qSigWithQuery,
		"X-NPS-Timestamp": ts,
		"X-NPS-Nonce":     "q-nonce-2",
	}); rr.Code != http.StatusOK {
		t.Fatalf("expected HMAC signature binding query string to succeed, got %d", rr.Code)
	}
	bodySigNoHash := crypt.HmacSha256("hmac_query_body_secret", ts+"\nb-nonce-1\nPOST\n/client/list")
	if rr := doReq(http.MethodPost, "/client/list", url.Values{"offset": {"0"}, "limit": {"5"}}, nil, map[string]string{
		"X-NPS-Signature": bodySigNoHash,
		"X-NPS-Timestamp": ts,
		"X-NPS-Nonce":     "b-nonce-1",
	}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected POST with non-empty body and missing X-NPS-Body-SHA256 to return 401, got %d", rr.Code)
	}

	// 3. /auth/getauthkey with crypt_type=aes-gcm
	rrGCM := doReq(http.MethodPost, "/auth/getauthkey", url.Values{"crypt_type": {"aes-gcm"}}, nil, nil)
	var gcmResp map[string]interface{}
	if err := json.Unmarshal(rrGCM.Body.Bytes(), &gcmResp); err != nil || gcmResp["status"] != float64(1) || gcmResp["crypt_type"] != "aes-gcm" {
		t.Fatalf("expected status=1 aes-gcm response, got %s (%v)", rrGCM.Body.String(), err)
	}
	gcmBytes, err := hex.DecodeString(gcmResp["crypt_auth_key"].(string))
	if err != nil {
		t.Fatalf("decode gcm hex: %v", err)
	}
	plainKey, err := crypt.AesGcmDecrypt(gcmBytes, []byte("customgcmkey123456789012"))
	if err != nil || string(plainKey) != "hmac_query_body_secret" {
		t.Fatalf("AesGcmDecrypt mismatch: %q (%v)", plainKey, err)
	}

	// 4. Registration enforces min password length (>= 6) and assigns default quotas
	shortReg := doReqWithTLS(http.MethodPost, "/login/register", url.Values{
		"username": {"shortpwuser"},
		"password": {"12345"},
	}, nil, nil, true, "198.51.100.71:1234")
	if !strings.Contains(shortReg.Body.String(), "at least 6") {
		t.Fatalf("expected short password rejection on register, got %s", shortReg.Body.String())
	}
	okReg := doReqWithTLS(http.MethodPost, "/login/register", url.Values{
		"username": {"quotauser1"},
		"password": {"strongpass1"},
	}, nil, nil, true, "198.51.100.72:1234")
	if !strings.Contains(okReg.Body.String(), `"status":1`) && !strings.Contains(okReg.Body.String(), `"status": 1`) {
		t.Fatalf("expected registration success, got %s", okReg.Body.String())
	}
	var regCli *file.Client
	db.JsonDb.Clients.Range(func(_, v interface{}) bool {
		cl := v.(*file.Client)
		if cl.WebUserName == "quotauser1" {
			regCli = cl
			return false
		}
		return true
	})
	if regCli == nil {
		t.Fatal("registered client not found in DB")
	}
	defer func() { _ = db.DelClient(regCli.Id) }()
	if regCli.MaxTunnelNum != 10 || regCli.MaxConn != 100 || regCli.RateLimit != 1024 || regCli.Flow.FlowLimit != 1024 {
		t.Fatalf("expected default self-registration quotas (10/100/1024/1024), got tun=%d conn=%d rate=%d flow=%d",
			regCli.MaxTunnelNum, regCli.MaxConn, regCli.RateLimit, regCli.Flow.FlowLimit)
	}

	// 5. ClientController.Add enforces >= 6 char web_password
	adminCookies := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"adminpass"}}, nil, nil).Result().Cookies()
	adminPage := doReq(http.MethodGet, "/client/list", nil, adminCookies, nil)
	am := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(adminPage.Body.String())
	adminCSRF := map[string]string{"X-CSRF-Token": am[1]}
	shortCliAdd := doReq(http.MethodPost, "/client/add", url.Values{
		"web_username": {"shortcli"},
		"web_password": {"abc"},
	}, adminCookies, adminCSRF)
	if !strings.Contains(shortCliAdd.Body.String(), "at least 6") {
		t.Fatalf("expected /client/add to reject <6 char web_password, got %s", shortCliAdd.Body.String())
	}
}

func TestHardenedCSPNonceAndBootstrap5Templates(t *testing.T) {
	setupTestWebApp(t, `
appname = nps
runmode = dev
web_username = admin
web_password = adminpass
allow_user_register = true
allow_user_login = true
allow_local_proxy = true
allow_multi_ip = true
system_info_display = true
`)
	db := file.GetDb()
	cli := &file.Client{Id: 77, VerifyKey: "vkey-csp-77", Status: true, Cnf: &file.Config{}, Flow: &file.Flow{}}
	if err := db.NewClient(cli); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = db.DelClient(cli.Id) }()
	tun := &file.Tunnel{Id: 78, Mode: "tcp", Port: 26078, Status: true, Client: cli, Target: &file.Target{TargetStr: "127.0.0.1:80"}, Flow: &file.Flow{}}
	if err := db.NewTask(tun); err != nil {
		t.Fatalf("NewTask: %v", err)
	}
	defer func() { _ = db.DelTask(tun.Id) }()
	h := &file.Host{Id: 79, Host: "csp.example.com", Scheme: "all", Location: "/", Client: cli, Target: &file.Target{TargetStr: "127.0.0.1:80"}, Flow: &file.Flow{}}
	if err := db.NewHost(h); err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	defer func() { _ = db.DelHost(h.Id) }()

	loginRR := doReq(http.MethodPost, "/login/verify", url.Values{"username": {"admin"}, "password": {"adminpass"}}, nil, nil)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRR.Code)
	}
	cookies := loginRR.Result().Cookies()

	scriptSrcRe := regexp.MustCompile(`script-src\s+([^;]+)`)
	nonceValRe := regexp.MustCompile(`^'self'\s+'nonce-([A-Za-z0-9_-]{16,})'$`)
	scriptTagRe := regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	inlineHandlerRe := regexp.MustCompile(`(?i)\b(onclick|onsubmit|onchange|onload)\s*=|javascript:|\bdata-toggle\s*=|popper\.min\.js`)
	staticRefRe := regexp.MustCompile(`(?i)(?:src|href)="(/static/[^"?#]+)"`)

	// Uniqueness check across two requests
	r1 := doReq(http.MethodGet, "/login/index", nil, nil, nil)
	r2 := doReq(http.MethodGet, "/login/index", nil, nil, nil)
	m1 := scriptSrcRe.FindStringSubmatch(r1.Header().Get("Content-Security-Policy"))
	m2 := scriptSrcRe.FindStringSubmatch(r2.Header().Get("Content-Security-Policy"))
	if len(m1) < 2 || len(m2) < 2 {
		t.Fatalf("missing script-src in CSP header: %q / %q", r1.Header().Get("Content-Security-Policy"), r2.Header().Get("Content-Security-Policy"))
	}
	n1 := nonceValRe.FindStringSubmatch(strings.TrimSpace(m1[1]))
	n2 := nonceValRe.FindStringSubmatch(strings.TrimSpace(m2[1]))
	if len(n1) < 2 || len(n2) < 2 {
		t.Fatalf("script-src did not match strict nonce policy: %q / %q", m1[1], m2[1])
	}
	if n1[1] == n2[1] {
		t.Fatalf("expected unique CSP nonce per request, got identical %q", n1[1])
	}

	paths := []string{
		"/login/index",
		"/login/register",
		"/index/index",
		"/client/list",
		"/client/add",
		"/client/edit?id=77",
		"/index/tcp",
		"/index/hostlist",
		"/index/add",
		"/index/edit?id=78",
		"/index/addhost",
		"/index/edithost?id=79",
		"/index/changepassword",
		"/index/help",
	}

	staticRoot := filepath.Clean(filepath.Join("..", "static"))
	for _, p := range paths {
		var c []*http.Cookie
		if !strings.HasPrefix(p, "/login/") {
			c = cookies
		}
		rr := doReq(http.MethodGet, p, nil, c, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s returned status %d", p, rr.Code)
		}
		csp := rr.Header().Get("Content-Security-Policy")
		sm := scriptSrcRe.FindStringSubmatch(csp)
		if len(sm) < 2 {
			t.Fatalf("%s missing script-src in CSP: %q", p, csp)
		}
		scriptSrc := strings.TrimSpace(sm[1])
		if strings.Contains(scriptSrc, "unsafe-inline") {
			t.Fatalf("%s script-src still allows unsafe-inline: %q", p, scriptSrc)
		}
		nm := nonceValRe.FindStringSubmatch(scriptSrc)
		if len(nm) < 2 {
			t.Fatalf("%s script-src does not match strict nonce format: %q", p, scriptSrc)
		}
		nonce := nm[1]

		body := rr.Body.String()
		if loc := inlineHandlerRe.FindString(body); loc != "" {
			t.Fatalf("%s contains forbidden inline handler / legacy BS4 token: %q", p, loc)
		}

		for _, stm := range scriptTagRe.FindAllStringSubmatch(body, -1) {
			attrs := stm[1]
			if strings.Contains(strings.ToLower(attrs), "src=") {
				continue
			}
			expectedAttr := `nonce="` + nonce + `"`
			if !strings.Contains(attrs, expectedAttr) {
				t.Fatalf("%s inline <script %s> missing matching %s", p, attrs, expectedAttr)
			}
		}

		for _, sref := range staticRefRe.FindAllStringSubmatch(body, -1) {
			rel := strings.TrimPrefix(sref[1], "/static/")
			full := filepath.Join(staticRoot, filepath.FromSlash(rel))
			if _, err := os.Stat(full); err != nil {
				t.Fatalf("%s references missing static asset %s (%v)", p, sref[1], err)
			}
		}
	}
}
