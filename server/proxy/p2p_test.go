package proxy

import (
	"net"
	"testing"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
)

// TestP2PVisitorProbeStartsSingleWaiter ensures repeated UDP visitor probes for
// the same P2P key cannot spawn multiple waitVisitorMatch goroutines and
// exhaust the waiterSem pool, and that the waiting flag is cleared (and the
// slot released) when the waiter exits.
func TestP2PVisitorProbeStartsSingleWaiter(t *testing.T) {
	db := file.InitDbForTest(t.TempDir())

	cli := &file.Client{
		Id:        1,
		VerifyKey: "p2p-waiter-dedupe-vkey",
		Status:    true,
		Cnf:       &file.Config{},
		Flow:      &file.Flow{},
	}
	if err := db.NewClient(cli); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	task := &file.Tunnel{
		Id:       1,
		Mode:     "p2p",
		Password: "p2p-waiter-dedupe-password",
		Status:   true,
		Client:   cli,
		Target:   &file.Target{TargetStr: "127.0.0.1:22"},
		Flow:     &file.Flow{},
	}
	if err := db.NewTask(task); err != nil {
		t.Fatalf("NewTask: %v", err)
	}

	s := NewP2PServer(0)
	defer func() { _ = s.Close() }()

	key := crypt.Md5(task.Password)
	visitor := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40123}
	probe := key + common.CONN_DATA_SEQ + common.WORK_P2P_VISITOR + common.CONN_DATA_SEQ

	entry := func() *p2p {
		s.p2pMu.Lock()
		defer s.p2pMu.Unlock()
		return s.p2p[key]
	}
	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	// First visitor probe reserves the single waiter slot for this key.
	s.handleP2P(visitor, probe)
	waitFor("first waiter reservation", func() bool {
		v := entry()
		if v == nil {
			return false
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		return v.waiting
	})

	// Duplicate probes (as encountered when UDP test packets are retransmitted)
	// must not start additional waiters or consume extra semaphore slots.
	for i := 0; i < 8; i++ {
		s.handleP2P(visitor, probe)
	}
	waitFor("single waiter slot", func() bool { return len(s.waiterSem) == 1 })
	if got := len(s.waiterSem); got != 1 {
		t.Fatalf("expected exactly 1 occupied waiter slot after duplicate probes, got %d", got)
	}
	v := entry()
	if v == nil {
		t.Fatal("p2p entry disappeared after duplicate probes")
	}
	v.mu.Lock()
	waiting := v.waiting
	v.mu.Unlock()
	if !waiting {
		t.Fatal("expected waiting flag to remain set after duplicate visitor probes")
	}

	// Closing the server ends waitVisitorMatch; it must clear the waiting flag
	// and release the reserved waiter slot.
	_ = s.Close()
	waitFor("waiter cleanup", func() bool {
		if len(s.waiterSem) != 0 {
			return false
		}
		vv := entry()
		if vv == nil {
			return true
		}
		vv.mu.Lock()
		defer vv.mu.Unlock()
		return !vv.waiting
	})
	if got := len(s.waiterSem); got != 0 {
		t.Fatalf("expected waiter slot to be released, got %d occupied", got)
	}
}
