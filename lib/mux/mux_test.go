package nps_mux

import (
	"bytes"
	"io"
	"math"
	"net"
	"sync"
	"testing"
	"time"
)

func TestMuxStreamEchoAndConcurrentClose(t *testing.T) {
	c1, c2 := net.Pipe()
	serverMux := NewMux(c1, "tcp", 60)
	clientMux := NewMux(c2, "tcp", 60)

	// Accept streams on serverMux and echo bytes back
	go func() {
		for {
			s, err := serverMux.Accept()
			if err != nil {
				return
			}
			go func(stream net.Conn) {
				defer stream.Close()
				_, _ = io.Copy(stream, stream)
			}(s)
		}
	}()

	payload := bytes.Repeat([]byte("nps-rebuild-mux-payload-0123456789"), 200)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			stream, err := clientMux.NewConn()
			if err != nil {
				t.Errorf("NewConn failed: %v", err)
				return
			}
			defer stream.Close()

			writeDone := make(chan error, 1)
			go func() {
				_, werr := stream.Write(payload)
				writeDone <- werr
			}()

			got := make([]byte, len(payload))
			if _, err := io.ReadFull(stream, got); err != nil {
				t.Errorf("ReadFull failed: %v", err)
				return
			}
			if err := <-writeDone; err != nil {
				t.Errorf("Write failed: %v", err)
				return
			}
			if !bytes.Equal(got, payload) {
				t.Errorf("echo mismatch")
			}
		}()
	}
	wg.Wait()

	// Concurrent Close calls must be race-free and never panic
	var closeWg sync.WaitGroup
	for i := 0; i < 4; i++ {
		closeWg.Add(2)
		go func() {
			defer closeWg.Done()
			_ = clientMux.Close()
		}()
		go func() {
			defer closeWg.Done()
			_ = serverMux.Close()
		}()
	}
	closeWg.Wait()

	if !clientMux.IsClosed() || !serverMux.IsClosed() {
		t.Fatal("expected both mux instances to report IsClosed()==true")
	}

	// NewConn after Close must return immediately instead of hanging 2 minutes
	done := make(chan error, 1)
	go func() {
		_, err := clientMux.NewConn()
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error from NewConn on closed mux")
		}
	case <-time.After(time.Second):
		t.Fatal("NewConn hung on closed mux")
	}
}

func TestLatencyCounter(t *testing.T) {
	lc := newLatencyCounter()
	v1 := lc.Latency(0.05)
	if v1 <= 0 || v1 != 0.05 {
		t.Fatalf("unexpected first latency: %v", v1)
	}
	v2 := lc.Latency(0.01)
	if v2 <= 0 || v2 > 0.05 {
		t.Fatalf("unexpected updated latency: %v", v2)
	}
}

func TestWindowBufferPoolShortSliceNoPanic(t *testing.T) {
	windowBuff.Put([]byte("short"))
	buf := windowBuff.Get()
	if len(buf) != poolSizeWindow {
		t.Fatalf("expected poolSizeWindow (%d), got %d", poolSizeWindow, len(buf))
	}
	windowBuff.Put(buf)
}

func TestSendWindowExpiredDeadlineReturnsImmediately(t *testing.T) {
	sw := new(sendWindow)
	sw.New(nil)
	sw.SetTimeOut(time.Now().Add(-time.Second))

	done := make(chan error, 1)
	go func() {
		done <- sw.waitReceiveWindow()
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected timeout error on expired write deadline")
		}
	case <-time.After(time.Second):
		t.Fatal("waitReceiveWindow hung instead of timing out immediately on expired deadline")
	}
}

func TestWriteBandwidthZeroDurationNoInfAndWindowClamp(t *testing.T) {
	wb := newWriteBandwidth()
	wb.bufLength = 1024
	wb.duration = 0
	wb.calcBandWidth()
	got := wb.Get()
	if math.IsNaN(got) || math.IsInf(got, 0) || got != 0 {
		t.Fatalf("expected 0 bandwidth on zero duration, got %v", got)
	}
}

func TestZeroLengthPingFrameDoesNotCloseMuxAndGetIdWraparound(t *testing.T) {
	c1, c2 := net.Pipe()
	m := NewMux(c1, "tcp", 60)
	defer m.Close()
	defer c2.Close()

	// Drain initial ping sent by m so c2 doesn't block
	go func() {
		_, _ = io.Copy(io.Discard, c2)
	}()

	// Send a malformed 0-length muxPingFlag frame: flag(1)=0, id(4)=-1, len(2)=0
	zeroPing := []byte{byte(muxPingFlag), 0xff, 0xff, 0xff, 0xff, 0x00, 0x00}
	if _, err := c2.Write(zeroPing); err != nil {
		t.Fatalf("write zeroPing: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if m.IsClosed() {
		t.Fatal("zero-length muxPingFlag frame must not kill Mux connection")
	}

	// Verify getId wraps cleanly near MaxInt32 without recursing or returning <=0
	m.id = math.MaxInt32 - 5
	id := m.getId()
	if id <= 0 {
		t.Fatalf("expected positive stream id after wraparound, got %d", id)
	}
}

func TestMuxRejectsEmptyDataFrameAndSupportsConcurrentWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	mSrv := NewMux(c1, "tcp", 60)
	mCli := NewMux(c2, "tcp", 60)
	defer mSrv.Close()
	defer mCli.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if sc, err := mSrv.Accept(); err == nil {
			accepted <- sc
		}
	}()

	cc, err := mCli.NewConn()
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer cc.Close()
	sc := <-accepted
	defer sc.Close()

	// Calling newMsg directly with a zero-length muxNewMsg must NOT push an empty element into receiveWindow
	mc := sc.(*conn)
	zeroPack := &muxPackager{flag: muxNewMsg, id: mc.connId}
	if err := mSrv.newMsg(mc, zeroPack); err != nil {
		t.Fatalf("unexpected error ignoring empty frame: %v", err)
	}
	if qLen := mc.receiveWindow.bufQueue.Len(); qLen != 0 {
		t.Fatalf("expected queue length 0, got %d", qLen)
	}

	// Concurrent writes on the same mux.conn must be race-free
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = cc.Write([]byte("chunk-data-12345678"))
		}()
	}
	expected := 8 * len("chunk-data-12345678")
	got := make([]byte, expected)
	_ = sc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatalf("ReadFull after concurrent writes: %v", err)
	}
	wg.Wait()

	// writeBandwidth.SetCopySize accepts full >64KB counts without uint16 wraparound
	wb := newWriteBandwidth()
	wb.SetCopySize(65536)
	if wb.bufLength != 65536 {
		t.Fatalf("expected bufLength=65536 without uint16 truncation, got %d", wb.bufLength)
	}

	// priorityQueue.Push after Stop returns false without retaining elements
	pq := new(priorityQueue)
	pq.New()
	pq.Stop()
	pack := muxPack.Get()
	if pq.Push(pack) {
		t.Fatal("expected Push on stopped priorityQueue to return false")
	}
	muxPack.Put(pack)
}

func TestMuxReadDeadlineTimeoutKeepsStreamAndSendWindowAllowNonBlocking(t *testing.T) {
	// 1. Verify sendWindow.allow never deadlocks on a full/unread buffered setSizeCh
	sw := new(sendWindow)
	sw.New(nil)
	sw.allow()
	sw.allow() // must not block when setSizeCh already has a signal

	// 2. Verify duplicate stream ID detection in connQueue
	q := new(connQueue)
	q.New()
	cStub1 := &conn{connId: 42}
	cStub2 := &conn{connId: 43}
	q.Push(cStub1)
	q.Push(cStub2)
	if q.Len() != 2 || !q.Contains(42) || !q.Contains(43) || q.Contains(99) {
		t.Fatalf("unexpected queue state len=%d contains42=%v contains99=%v", q.Len(), q.Contains(42), q.Contains(99))
	}

	// 3. Verify SetReadDeadline timeout does NOT permanently close the receiveWindow
	c1, c2 := net.Pipe()
	mSrv := NewMux(c1, "tcp", 60)
	mCli := NewMux(c2, "tcp", 60)
	defer mSrv.Close()
	defer mCli.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if sc, err := mSrv.Accept(); err == nil {
			accepted <- sc
		}
	}()

	cc, err := mCli.NewConn()
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer cc.Close()
	sc := <-accepted
	defer sc.Close()

	if err := sc.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 16)
	if _, err := sc.Read(buf); err == nil {
		t.Fatal("expected read deadline timeout error")
	}

	// Stream must still deliver subsequent writes once deadline is extended
	if err := sc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("extend SetReadDeadline: %v", err)
	}
	want := []byte("alive-after-timeout")
	if _, err := cc.Write(want); err != nil {
		t.Fatalf("write after timeout: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatalf("expected stream to remain usable after read timeout, got err: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
