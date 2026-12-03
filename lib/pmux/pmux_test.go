package pmux

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestPortMux_Close(t *testing.T) {
	// Pick an unused ephemeral port first
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate ephemeral port: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	pMux := NewPortMux(port, "localhost")
	defer pMux.Close()

	httpListener := pMux.GetHttpListener()
	done := make(chan error, 1)
	go func() {
		_, err := httpListener.Accept()
		done <- err
	}()

	time.Sleep(50 * time.Millisecond)
	if err := pMux.Close(); err != nil {
		t.Fatalf("unexpected close error: %v", err)
	}

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error from Accept after Close, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not unblock after PortMux.Close")
	}
}

func TestPortConnSmallBufferReadAndCaseInsensitiveHost(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Verify PortConn.Read with small buffer slices rs[pConn.start:] instead of repeating rs[0:]
	pc := newPortConn(c2, []byte("ABCDEFGH"), false)
	chunk := make([]byte, 3)
	n1, err := pc.Read(chunk)
	if err != nil || string(chunk[:n1]) != "ABC" {
		t.Fatalf("first read = %q (%v)", string(chunk[:n1]), err)
	}
	n2, err := pc.Read(chunk)
	if err != nil || string(chunk[:n2]) != "DEF" {
		t.Fatalf("second read = %q (%v), want DEF", string(chunk[:n2]), err)
	}
	n3, err := pc.Read(chunk)
	if err != nil || string(chunk[:n3]) != "GH" {
		t.Fatalf("third read = %q (%v), want GH", string(chunk[:n3]), err)
	}

	// Verify PortMux routes uppercase HOST: to managerConn
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral port: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	pMux := NewPortMux(port, "admin.example.com")
	defer pMux.Close()

	mgrDone := make(chan net.Conn, 1)
	go func() {
		if mc, err := pMux.GetManagerListener().Accept(); err == nil {
			mgrDone <- mc
		}
	}()

	cli, err := net.DialTimeout("tcp", pMux.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial pmux: %v", err)
	}
	defer cli.Close()
	_, _ = cli.Write([]byte("GET / HTTP/1.1\r\nHOST: ADMIN.EXAMPLE.COM:8080\r\n\r\n"))

	select {
	case mc := <-mgrDone:
		_ = mc.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("expected uppercase HOST header to route to manager listener")
	}
}

func TestPortListenerCloseUnblocksAcceptAndNilListenerNoPanic(t *testing.T) {
	pMux := &PortMux{
		doneCh:      make(chan struct{}),
		clientConn:  make(chan *PortConn),
		httpConn:    make(chan *PortConn),
		httpsConn:   make(chan *PortConn),
		managerConn: make(chan *PortConn),
	}
	// Listener is nil (simulates bind failure) -> must not panic
	pl := pMux.GetClientListener()
	if pl.Addr() != nil {
		t.Fatalf("expected nil Addr on unbound PortMux, got %v", pl.Addr())
	}
	done := make(chan error, 1)
	go func() {
		_, err := pl.Accept()
		done <- err
	}()
	time.Sleep(30 * time.Millisecond)
	if err := pl.Close(); err != nil {
		t.Fatalf("PortListener.Close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected Accept error after PortListener.Close")
		}
	case <-time.After(time.Second):
		t.Fatal("PortListener.Accept did not unblock after PortListener.Close")
	}
}

func TestPortMuxRoutesTLSBySNIToManagerOrHttps(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral port: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	pMux := NewPortMux(port, "admin.example.com")
	defer pMux.Close()

	mgrCh := make(chan net.Conn, 1)
	httpsCh := make(chan net.Conn, 1)
	go func() {
		if c, err := pMux.GetManagerListener().Accept(); err == nil {
			mgrCh <- c
		}
	}()
	go func() {
		if c, err := pMux.GetHttpsListener().Accept(); err == nil {
			httpsCh <- c
		}
	}()

	// 1. TLS ClientHello with SNI == managerHost routes to managerConn
	cliMgr, err := net.DialTimeout("tcp", pMux.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial pmux: %v", err)
	}
	defer cliMgr.Close()
	go func() {
		tc := tls.Client(cliMgr, &tls.Config{ServerName: "ADMIN.EXAMPLE.COM", InsecureSkipVerify: true})
		_ = tc.Handshake()
	}()
	select {
	case mc := <-mgrCh:
		buf := make([]byte, 5)
		if _, err := mc.Read(buf); err != nil || buf[0] != 0x16 {
			t.Fatalf("expected replayed TLS ClientHello on managerConn, got %x (%v)", buf, err)
		}
		_ = mc.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("TLS connection for managerHost SNI was not routed to manager listener")
	}

	// 2. TLS ClientHello with another SNI routes to httpsConn
	cliApp, err := net.DialTimeout("tcp", pMux.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial pmux app: %v", err)
	}
	defer cliApp.Close()
	go func() {
		tc := tls.Client(cliApp, &tls.Config{ServerName: "app.example.com", InsecureSkipVerify: true})
		_ = tc.Handshake()
	}()
	select {
	case hc := <-httpsCh:
		buf := make([]byte, 5)
		if _, err := hc.Read(buf); err != nil || buf[0] != 0x16 {
			t.Fatalf("expected replayed TLS ClientHello on httpsConn, got %x (%v)", buf, err)
		}
		_ = hc.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("TLS connection for app SNI was not routed to https listener")
	}
}
