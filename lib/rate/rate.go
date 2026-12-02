package rate

import (
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

type Rate struct {
	bucketSize        int64
	bucketSurplusSize int64
	bucketAddSize     int64
	consumedBytes     int64
	stopChan          chan struct{}
	stopOnce          sync.Once
	NowRate           int64
}

// MarshalJSON serializes NowRate using atomic load so concurrent JSON encoding is race-free.
func (s *Rate) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("null"), nil
	}
	return []byte(fmt.Sprintf(`{"NowRate":%d}`, atomic.LoadInt64(&s.NowRate))), nil
}

func NewRate(addSize int64) *Rate {
	if addSize <= 0 {
		addSize = 1
	} else if addSize > math.MaxInt64/2 {
		addSize = math.MaxInt64 / 2
	}
	return &Rate{
		bucketSize:        addSize * 2,
		bucketSurplusSize: 0,
		bucketAddSize:     addSize,
		stopChan:          make(chan struct{}),
	}
}

func (s *Rate) Start() {
	go s.session()
}

func (s *Rate) add(size int64) {
	if size <= 0 {
		return
	}
	for {
		surplus := atomic.LoadInt64(&s.bucketSurplusSize)
		next := surplus + size
		if next > s.bucketSize {
			next = s.bucketSize
		}
		if next == surplus {
			return
		}
		if atomic.CompareAndSwapInt64(&s.bucketSurplusSize, surplus, next) {
			return
		}
	}
}

// ReturnBucket returns unused tokens back to the bucket.
func (s *Rate) ReturnBucket(size int64) {
	s.add(size)
}

// Stop stops the background token refill goroutine. Safe to call multiple times.
func (s *Rate) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopChan)
	})
}

// Get blocks until size tokens are consumed, chunking requests larger than bucketSize
// so low rate limits (e.g. < 16 KB/s with a 32 KB copy buffer) never deadlock.
func (s *Rate) Get(size int64) {
	remaining := size
	for remaining > 0 {
		need := remaining
		if need > s.bucketSize {
			need = s.bucketSize
		}
		if s.tryTake(need) {
			remaining -= need
			continue
		}
		ticker := time.NewTicker(time.Millisecond * 50)
		for remaining > 0 {
			need = remaining
			if need > s.bucketSize {
				need = s.bucketSize
			}
			select {
			case <-s.stopChan:
				ticker.Stop()
				return
			case <-ticker.C:
				if s.tryTake(need) {
					remaining -= need
				}
			}
		}
		ticker.Stop()
	}
}

func (s *Rate) tryTake(need int64) bool {
	for {
		surplus := atomic.LoadInt64(&s.bucketSurplusSize)
		if surplus < need {
			return false
		}
		if atomic.CompareAndSwapInt64(&s.bucketSurplusSize, surplus, surplus-need) {
			atomic.AddInt64(&s.consumedBytes, need)
			return true
		}
	}
}

func (s *Rate) session() {
	ticker := time.NewTicker(time.Second * 1)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			consumed := atomic.SwapInt64(&s.consumedBytes, 0)
			atomic.StoreInt64(&s.NowRate, consumed)
			s.add(s.bucketAddSize)
		case <-s.stopChan:
			return
		}
	}
}
