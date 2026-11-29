package conn

import (
	"net"
	"testing"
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
