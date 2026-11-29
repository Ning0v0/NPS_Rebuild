package rate

import (
	"sync"
	"testing"
	"time"
)

func TestRateLimiterAndIdempotentStop(t *testing.T) {
	r := NewRate(1024)
	r.Start()
	r.ReturnBucket(512)
	r.Get(256)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.ReturnBucket(64)
			r.Get(32)
		}()
	}
	wg.Wait()

	// Stopping multiple times must neither panic nor block
	done := make(chan struct{})
	go func() {
		r.Stop()
		r.Stop()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Rate.Stop blocked on repeated call")
	}
}
