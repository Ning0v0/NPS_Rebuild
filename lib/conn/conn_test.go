package conn

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
)

func TestSendAndGetLinkInfo(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	sender := NewConn(c1)
	receiver := NewConn(c2)

	errCh := make(chan error, 1)
	go func() {
		_, err := sender.SendInfo(NewLink("tcp", "127.0.0.1:8080", false, true, "1.2.3.4:1111", false), "")
		errCh <- err
	}()

	lk, err := receiver.GetLinkInfo()
	if err != nil {
		t.Fatalf("GetLinkInfo failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("SendInfo failed: %v", err)
	}
	if lk.ConnType != "tcp" || lk.Host != "127.0.0.1:8080" || !lk.Compress {
		t.Fatalf("unexpected link: %+v", lk)
	}
}

func TestGetInfoEOFNoPanic(t *testing.T) {
	c1, c2 := net.Pipe()
	_ = c1.Close()
	defer c2.Close()

	receiver := NewConn(c2)
	if _, err := receiver.GetHostInfo(); err == nil {
		t.Fatal("expected error from GetHostInfo on closed pipe")
	}
	if _, err := receiver.GetConfigInfo(); err == nil {
		t.Fatal("expected error from GetConfigInfo on closed pipe")
	}
	if _, err := receiver.GetTaskInfo(); err == nil {
		t.Fatal("expected error from GetTaskInfo on closed pipe")
	}
}

func TestGetConnCryptAndSnappyCombined(t *testing.T) {
	crypt.InitTls()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srv := GetConn(c1, true, true, nil, true)
	cli := GetConn(c2, true, true, nil, false)

	payload := bytes.Repeat([]byte("hello-nps-compressed-and-encrypted!"), 100)
	errCh := make(chan error, 1)
	go func() {
		defer srv.Close()
		_, err := srv.Write(payload)
		errCh <- err
	}()

	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server write failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}

	// Verify 0.26.x wire compatibility: server configured with Crypt=true, Compress=true
	// must communicate seamlessly with a legacy 0.26.x TLS-only client (Crypt=true, Compress=false).
	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	srv2 := GetConn(c3, true, true, nil, true)
	legacyCli := GetConn(c4, true, false, nil, false)
	errCh2 := make(chan error, 1)
	go func() {
		defer srv2.Close()
		_, err := srv2.Write([]byte("legacy-0.26-compat"))
		errCh2 <- err
	}()
	got2, err := io.ReadAll(legacyCli)
	if err != nil || string(got2) != "legacy-0.26-compat" || <-errCh2 != nil {
		t.Fatalf("legacy 0.26.x Crypt+Compress compatibility failed: got=%q err=%v", string(got2), err)
	}

	// Verify Snappy compression still activates when Crypt=false, Compress=true
	c5, c6 := net.Pipe()
	defer c5.Close()
	defer c6.Close()
	srv3 := GetConn(c5, false, true, nil, true)
	cli3 := GetConn(c6, false, true, nil, false)
	go func() {
		defer srv3.Close()
		_, _ = srv3.Write([]byte("snappy-only-data"))
	}()
	got3, err := io.ReadAll(cli3)
	if err != nil || string(got3) != "snappy-only-data" {
		t.Fatalf("snappy-only mode failed: got=%q err=%v", string(got3), err)
	}
}

func TestGetHostPostBodyAndIPv6AndBounds(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		_, _ = c1.Write([]byte("POST http://[::1]:8080/submit HTTP/1.1\r\nHost: [::1]:8080\r\nContent-Length: 11\r\n\r\nhello=world"))
	}()

	nc := NewConn(c2)
	method, addr, rb, err, req := nc.GetHost()
	if err != nil {
		t.Fatalf("GetHost failed: %v", err)
	}
	if method != "POST" || addr != "[::1]:8080" || req.Host != "[::1]:8080" {
		t.Fatalf("unexpected GetHost result: method=%q addr=%q host=%q", method, addr, req.Host)
	}
	if !bytes.Contains(rb, []byte("hello=world")) {
		t.Fatalf("expected raw bytes to retain POST body, got %q", string(rb))
	}

	if _, err := nc.GetShortContent(-5); err == nil {
		t.Fatal("expected error on negative length")
	}
}

func TestSetReadDeadlineBySecondWorksOnGenericNetConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	nc := NewConn(c2)
	nc.SetReadDeadlineBySecond(1)
	buf := make([]byte, 4)
	start := time.Now()
	_, err := nc.Read(buf)
	if err == nil {
		t.Fatal("expected timeout error on generic net.Conn (net.Pipe)")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("deadline took too long: %v", time.Since(start))
	}
}

func TestGetHostRejectsEmptyHost(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		_, _ = c1.Write([]byte("GET /admin HTTP/1.0\r\n\r\n"))
	}()

	nc := NewConn(c2)
	_, addr, _, err, _ := nc.GetHost()
	if err == nil {
		t.Fatalf("expected error for HTTP request missing Host header, got addr=%q", addr)
	}
}

func TestReadFlagAndShortContent(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	go func() {
		_, _ = c1.Write([]byte(common.WORK_MAIN))
		_, _ = c1.Write([]byte("hi"))
		_ = c1.Close()
	}()

	nc := NewConn(c2)
	flag, err := nc.ReadFlag()
	if err != nil || flag != common.WORK_MAIN {
		t.Fatalf("expected flag=%q nil err, got flag=%q err=%v", common.WORK_MAIN, flag, err)
	}
	if _, err := nc.ReadFlag(); err == nil {
		t.Fatal("expected error reading truncated 4-byte flag on closed peer")
	}
}
