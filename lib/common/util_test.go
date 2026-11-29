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
