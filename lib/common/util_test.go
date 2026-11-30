package common

import (
	"bytes"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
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
	got := GetPorts("80,443,8000-8002,65536,80,8000-8002,9000-8000")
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

func TestReadUDPDatagramMalformedNoPanicAndIPv6(t *testing.T) {
	// 1. Oversized Rsv=0xffff used to trigger slice bounds panic
	oversized := []byte{0xff, 0xff, 0x00, ipV4, 127, 0, 0, 1, 0, 80}
	if _, err := ReadUDPDatagram(bytes.NewReader(oversized)); err == nil {
		t.Fatal("expected error for oversized Rsv UDP datagram")
	}
	// 2. Truncated IPv4 datagram (6 bytes < hlen 10) used to panic with negative makeslice len
	truncated := []byte{0x00, 0x00, 0x00, ipV4, 127, 0}
	if _, err := ReadUDPDatagram(bytes.NewReader(truncated)); err == nil {
		t.Fatal("expected error for truncated UDP datagram")
	}
	// 3. Valid IPv6 round-trip
	udpAddr := &net.UDPAddr{IP: net.ParseIP("::1"), Port: 5353}
	socksAddr := ToSocksAddr(udpAddr)
	if socksAddr.Type != ipV6 {
		t.Fatalf("expected ipV6 type, got %d", socksAddr.Type)
	}
	var buf bytes.Buffer
	orig := NewUDPDatagram(NewUDPHeader(0, 0, socksAddr), []byte("dns-query"))
	if err := orig.Write(&buf); err != nil {
		t.Fatalf("Write UDPDatagram: %v", err)
	}
	got, err := ReadUDPDatagram(&buf)
	if err != nil || string(got.Data) != "dns-query" || got.Header.Addr.Port != 5353 {
		t.Fatalf("ReadUDPDatagram round-trip failed: %+v (%v)", got, err)
	}
}

func TestGetEnvMapPreservesEqualsAndHeaderSanitization(t *testing.T) {
	t.Setenv("NPS_TEST_B64", "YWJj==123=")
	env := GetEnvMap()
	if env["NPS_TEST_B64"] != "YWJj==123=" {
		t.Fatalf("GetEnvMap dropped value containing '=': %q", env["NPS_TEST_B64"])
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	ChangeHostAndHeader(req, "safe.host\r\nX-Injected: evil", "X-Test: val\rInjected\nBad Header Name: nope", "127.0.0.1:1234", true)
	if strings.ContainsAny(req.Host, "\r\n") {
		t.Fatalf("CRLF was not stripped from Host: %q", req.Host)
	}
	if strings.ContainsAny(req.Header.Get("X-Test"), "\r\n") || req.Header.Get("X-Test") != "valInjected" {
		t.Fatalf("CR was not stripped from header value: %q", req.Header.Get("X-Test"))
	}
	if req.Header.Get("Bad Header Name") != "" {
		t.Fatalf("invalid header name with spaces should be rejected")
	}
}

func TestCheckAuthStrictBasicAndProxyFallbackAndFileExists(t *testing.T) {
	// Reject non-Basic Authorization scheme (e.g. Bearer with valid base64 user:pass)
	reqBearerOnly := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	reqBearerOnly.Header.Set("Authorization", "Bearer dXNlcjpwYXNz") // user:pass
	if CheckAuth(reqBearerOnly, "user", "pass") {
		t.Fatal("CheckAuth must reject non-Basic Authorization scheme")
	}

	// Fallback to Proxy-Authorization when Authorization carries Bearer token for upstream API
	reqDual := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	reqDual.Header.Set("Authorization", "Bearer upstream-jwt-token")
	reqDual.Header.Set("Proxy-Authorization", "Basic dXNlcjpwYXNz")
	if !CheckAuth(reqDual, "user", "pass") {
		t.Fatal("CheckAuth must fall back to Proxy-Authorization when Authorization is Bearer")
	}

	if FileExists("") || FileExists("/nonexistent/path/for/nps/test") {
		t.Fatal("FileExists must return false for empty or nonexistent path")
	}

	// Empty SOCKS5 UDP domain name must be rejected
	emptyDomain := []byte{0x00, 0x00, 0x00, domainName, 0x00, 0x00, 0x50}
	if _, err := ReadUDPDatagram(bytes.NewReader(emptyDomain)); err == nil {
		t.Fatal("expected empty domain UDP datagram to be rejected")
	}

	// Framing headers Content-Length / Transfer-Encoding must not be injected via HeaderChange
	reqHdr := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	ChangeHostAndHeader(reqHdr, "", "Content-Length: 999\nTransfer-Encoding: chunked\nX-Custom: ok", "127.0.0.1:1234", false)
	if reqHdr.Header.Get("Content-Length") != "" || reqHdr.Header.Get("Transfer-Encoding") != "" || reqHdr.Header.Get("X-Custom") != "ok" {
		t.Fatalf("unexpected headers after ChangeHostAndHeader: %v", reqHdr.Header)
	}

	// IsPublicIP classification for CGNAT, private, IPv6 ULA, and public IPv4/IPv6
	if IsPublicIP(net.ParseIP("100.64.0.1")) || IsPublicIP(net.ParseIP("10.0.0.1")) || IsPublicIP(net.ParseIP("fd00::1")) {
		t.Fatal("private/CGNAT/ULA IPs must not be treated as public")
	}
	if !IsPublicIP(net.ParseIP("1.1.1.1")) || !IsPublicIP(net.ParseIP("2606:4700:4700::1111")) {
		t.Fatal("public IPv4 and IPv6 addresses must be recognized as public")
	}
}
