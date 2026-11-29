package rate

import (
	"sync"
	"sync/atomic"
	"time"
)

type Rate struct {
	bucketSize        int64
	bucketSurplusSize int64
	bucketAddSize     int64
	stopChan          chan struct{}
	stopOnce          sync.Once
	NowRate           int64
}

func NewRate(addSize int64) *Rate {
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
	surplus := atomic.LoadInt64(&s.bucketSurplusSize)
	if res := s.bucketSize - surplus; res < s.bucketAddSize {
		if res > 0 {
			atomic.AddInt64(&s.bucketSurplusSize, res)
		}
		return
	}
	atomic.AddInt64(&s.bucketSurplusSize, size)
}

// 回桶
func (s *Rate) ReturnBucket(size int64) {
	s.add(size)
}

// 停止
func (s *Rate) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopChan)
	})
}

func (s *Rate) Get(size int64) {
	if atomic.LoadInt64(&s.bucketSurplusSize) >= size {
		atomic.AddInt64(&s.bucketSurplusSize, -size)
		return
	}
	ticker := time.NewTicker(time.Millisecond * 100)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopChan:
			return
		case <-ticker.C:
			if atomic.LoadInt64(&s.bucketSurplusSize) >= size {
				atomic.AddInt64(&s.bucketSurplusSize, -size)
				return
			}
		}
	}
}

func (s *Rate) session() {
	ticker := time.NewTicker(time.Second * 1)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			surplus := atomic.LoadInt64(&s.bucketSurplusSize)
			if rs := s.bucketAddSize - surplus; rs > 0 {
				atomic.StoreInt64(&s.NowRate, rs)
			} else {
				atomic.StoreInt64(&s.NowRate, s.bucketSize-surplus)
			}
			s.add(s.bucketAddSize)
		case <-s.stopChan:
			return
		}
	}
}
