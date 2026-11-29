package cache

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestCacheConcurrentAndClear(t *testing.T) {
	c := New(16)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				k := fmt.Sprintf("k-%d-%d", id, i%20)
				c.Add(k, i)
				_, _ = c.Get(k)
				if i%25 == 0 {
					c.Remove(k)
				}
			}
		}(g)
	}
	wg.Wait()
	if c.Len() > 16 {
		t.Fatalf("cache len exceeded MaxEntries: %d", c.Len())
	}

	c.Clear()
	if c.Len() != 0 {
		t.Fatalf("expected len 0 after Clear, got %d", c.Len())
	}
	// Using cache after Clear must not panic
	c.Add("after-clear", 42)
	if v, ok := c.Get("after-clear"); !ok || v != 42 {
		t.Fatalf("unexpected Get after Clear: %v %v", v, ok)
	}
}

func TestCacheTTL(t *testing.T) {
	c := New(10)
	c.AddWithTTL("short", "val", 30*time.Millisecond)
	if v, ok := c.Get("short"); !ok || v != "val" {
		t.Fatalf("expected cache hit before TTL")
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok := c.Get("short"); ok {
		t.Fatal("expected cache miss after TTL expiry")
	}
}
