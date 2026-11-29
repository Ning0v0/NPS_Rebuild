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

func TestRateGetLargerThanBucketDoesNotDeadlock(t *testing.T) {
	// addSize=1024 -> bucketSize=2048; requesting 3072 (> bucketSize) used to deadlock forever.
	r := NewRate(1024)
	r.Start()
	defer r.Stop()

	done := make(chan struct{})
	go func() {
		r.ReturnBucket(2048)
		r.Get(3072)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Rate.Get deadlocked when request size exceeded bucketSize")
	}
}
