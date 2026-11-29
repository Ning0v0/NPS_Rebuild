package common

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/beego/beego/v2/core/logs"
)

func TestIsPortAndGetPorts(t *testing.T) {
	if !IsPort("1") || !IsPort("8080") || !IsPort("65535") {
		t.Fatal("expected valid ports to pass")
	}
	if IsPort("0") || IsPort("-1") || IsPort("65536") || IsPort("abc") {
		t.Fatal("expected invalid ports to fail")
	}
	got := GetPorts("80,443,8000-8002,65536")
	want := []int{80, 443, 8000, 8001, 8002}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("GetPorts = %v, want %v", got, want)
	}
}

func TestCheckAuth(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	creds := base64.StdEncoding.EncodeToString([]byte("alice:secret:part"))
	req.Header.Set("Authorization", "Basic "+creds)
	if !CheckAuth(req, "alice", "secret:part") {
		t.Fatal("expected CheckAuth with colon in password to succeed")
	}
	if CheckAuth(req, "alice", "wrong") {
		t.Fatal("expected CheckAuth with wrong password to fail")
	}
}

func TestGeSynctMapLen(t *testing.T) {
	var m sync.Map
	m.Store("a", 1)
	m.Store("b", 2)
	if n := GeSynctMapLen(&m); n != 2 {
		t.Fatalf("GeSynctMapLen = %d, want 2", n)
	}
}

func TestStoreMsgConcurrent(t *testing.T) {
	logger := &StoreMsg{}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = logger.WriteMsg(&logs.LogMsg{When: time.Now(), Msg: "concurrent test log line payload", Level: 7})
				_ = GetLogMsg()
			}
		}()
	}
	wg.Wait()
	if len(GetLogMsg()) > MaxMsgLen {
		t.Fatalf("logMsgs exceeded MaxMsgLen: %d", len(GetLogMsg()))
	}
}

func TestIPv6AndModernDomainAndHeaderParsing(t *testing.T) {
	if got := GetIpByAddr("[2001:db8::1]:8080"); got != "2001:db8::1" {
		t.Fatalf("GetIpByAddr IPv6 = %q", got)
	}
	if got := GetPortByAddr("[::1]:9090"); got != 9090 {
		t.Fatalf("GetPortByAddr IPv6 = %d", got)
	}
	if got := FormatAddress("8080"); got != "127.0.0.1:8080" {
		t.Fatalf("FormatAddress port = %q", got)
	}
	if got := FormatAddress("[::1]:8080"); got != "[::1]:8080" {
		t.Fatalf("FormatAddress IPv6 = %q", got)
	}
	if !DomainCheck("api.service.network") || !DomainCheck("example.digital") {
		t.Fatal("expected modern TLDs to pass DomainCheck")
	}
	if DomainCheck("127.0.0.1") || DomainCheck("::1") {
		t.Fatal("expected IPs to fail DomainCheck")
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	ChangeHostAndHeader(req, "backend.internal", "Origin: https://app.example.com:8443\nX-Custom: a:b:c", "[2001:db8::9]:54321", true)
	if req.Host != "backend.internal" {
		t.Fatalf("Host = %q", req.Host)
	}
	if req.Header.Get("Origin") != "https://app.example.com:8443" {
		t.Fatalf("Origin header with colons truncated: %q", req.Header.Get("Origin"))
	}
	if req.Header.Get("X-Real-IP") != "2001:db8::9" {
		t.Fatalf("X-Real-IP IPv6 = %q", req.Header.Get("X-Real-IP"))
	}

	parsed, err := ParseStr("url=https://example.com/?a=1&b=2")
	if err != nil || parsed != "url=https://example.com/?a=1&b=2" {
		t.Fatalf("ParseStr corrupted ampersand: %q (err=%v)", parsed, err)
	}
}
