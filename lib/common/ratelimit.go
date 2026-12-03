package common

import (
	"sync"
	"time"
)

type rateEntry struct {
	count    int
	lastTime time.Time
}

// IPRateLimiter provides bounded, concurrency-safe per-IP rate limiting with
// LRU/oldest-entry eviction so full tables neither Fail-Open nor Fail-Closed.
type IPRateLimiter struct {
	mu         sync.Mutex
	maxCount   int
	window     time.Duration
	maxTracked int
	entries    map[string]*rateEntry
}

func NewIPRateLimiter(maxCount int, window time.Duration, maxTracked int) *IPRateLimiter {
	if maxTracked <= 0 {
		maxTracked = 10000
	}
	return &IPRateLimiter{
		maxCount:   maxCount,
		window:     window,
		maxTracked: maxTracked,
		entries:    make(map[string]*rateEntry),
	}
}

func (l *IPRateLimiter) pruneAndEvictLocked(now time.Time) {
	for k, v := range l.entries {
		if now.Sub(v.lastTime) >= l.window {
			delete(l.entries, k)
		}
	}
	for len(l.entries) >= l.maxTracked {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, v := range l.entries {
			if first || v.lastTime.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.lastTime
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		delete(l.entries, oldestKey)
	}
}

// IsBlocked returns true if ip has reached maxCount within the active window.
func (l *IPRateLimiter) IsBlocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.entries[ip]
	if !ok {
		return false
	}
	if now.Sub(rec.lastTime) >= l.window {
		delete(l.entries, ip)
		return false
	}
	return rec.count >= l.maxCount
}

// Allow consumes one request slot for ip (used for request-rate limits such as
// registration or auth key endpoints). Returns false when limit is reached.
func (l *IPRateLimiter) Allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if rec, ok := l.entries[ip]; ok {
		if now.Sub(rec.lastTime) >= l.window {
			rec.count = 1
			rec.lastTime = now
			return true
		}
		if rec.count >= l.maxCount {
			return false
		}
		rec.count++
		rec.lastTime = now
		return true
	}
	l.pruneAndEvictLocked(now)
	l.entries[ip] = &rateEntry{count: 1, lastTime: now}
	return true
}

// RecordFailure increments the failure count for ip within the current window.
func (l *IPRateLimiter) RecordFailure(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if rec, ok := l.entries[ip]; ok {
		if now.Sub(rec.lastTime) >= l.window {
			rec.count = 1
		} else {
			rec.count++
		}
		rec.lastTime = now
		return
	}
	l.pruneAndEvictLocked(now)
	l.entries[ip] = &rateEntry{count: 1, lastTime: now}
}

// Clear removes any failure tracking entry for ip.
func (l *IPRateLimiter) Clear(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}
