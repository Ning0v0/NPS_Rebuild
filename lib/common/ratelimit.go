package common

import (
	"container/list"
	"sync"
	"time"
)

type rateEntry struct {
	ip       string
	count    int
	lastTime time.Time
	elem     *list.Element
}

// IPRateLimiter provides bounded, concurrency-safe per-IP rate limiting with
// O(1) LRU eviction and O(1) amortized expiry pruning.
type IPRateLimiter struct {
	mu         sync.Mutex
	maxCount   int
	window     time.Duration
	maxTracked int
	entries    map[string]*rateEntry
	order      *list.List // front = oldest, back = most recently updated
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
		order:      list.New(),
	}
}

func (l *IPRateLimiter) evictExpiredOrOldestLocked(now time.Time) {
	// Prune expired entries from the oldest end in O(1) per expired entry.
	for l.order.Len() > 0 {
		front := l.order.Front()
		rec := front.Value.(*rateEntry)
		if now.Sub(rec.lastTime) < l.window {
			break
		}
		l.order.Remove(front)
		delete(l.entries, rec.ip)
	}
	// If still at capacity, evict the single oldest active entry in O(1).
	for len(l.entries) >= l.maxTracked && l.order.Len() > 0 {
		front := l.order.Front()
		rec := front.Value.(*rateEntry)
		l.order.Remove(front)
		delete(l.entries, rec.ip)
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
		l.order.Remove(rec.elem)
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
			l.order.MoveToBack(rec.elem)
			return true
		}
		if rec.count >= l.maxCount {
			return false
		}
		rec.count++
		rec.lastTime = now
		l.order.MoveToBack(rec.elem)
		return true
	}
	l.evictExpiredOrOldestLocked(now)
	rec := &rateEntry{ip: ip, count: 1, lastTime: now}
	rec.elem = l.order.PushBack(rec)
	l.entries[ip] = rec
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
		l.order.MoveToBack(rec.elem)
		return
	}
	l.evictExpiredOrOldestLocked(now)
	rec := &rateEntry{ip: ip, count: 1, lastTime: now}
	rec.elem = l.order.PushBack(rec)
	l.entries[ip] = rec
}

// Clear removes any failure tracking entry for ip.
func (l *IPRateLimiter) Clear(ip string) {
	l.mu.Lock()
	if rec, ok := l.entries[ip]; ok {
		l.order.Remove(rec.elem)
		delete(l.entries, ip)
	}
	l.mu.Unlock()
}
