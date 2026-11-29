package pmux

import (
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
