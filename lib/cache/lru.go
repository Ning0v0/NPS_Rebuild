package cache

import (
	"container/list"
	"sync"
	"time"
)

// Cache is a concurrency-safe LRU cache with optional per-entry TTL.
type Cache struct {
	// MaxEntries is the maximum number of cache entries before
	// an item is evicted. Zero means no limit.
	MaxEntries int

	// OnEvicted optionally specifies a callback function executed when an entry is purged.
	OnEvicted func(key Key, value interface{})

	mu    sync.Mutex
	ll    *list.List
	cache map[Key]*list.Element
}

// Key may be any comparable value.
type Key interface{}

type entry struct {
	key       Key
	value     interface{}
	expiresAt time.Time
}

// New creates a new concurrency-safe LRU Cache.
func New(maxEntries int) *Cache {
	return &Cache{
		MaxEntries: maxEntries,
		ll:         list.New(),
		cache:      make(map[Key]*list.Element),
	}
}

// Add inserts or updates a key with no expiration.
func (c *Cache) Add(key Key, value interface{}) {
	c.AddWithTTL(key, value, 0)
}

// AddWithTTL inserts or updates a key that expires after ttl (if ttl > 0).
func (c *Cache) AddWithTTL(key Key, value interface{}, ttl time.Duration) {
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = make(map[Key]*list.Element)
		c.ll = list.New()
	}
	if ee, ok := c.cache[key]; ok {
		c.ll.MoveToFront(ee)
		ent := ee.Value.(*entry)
		ent.value = value
		ent.expiresAt = exp
		return
	}
	ele := c.ll.PushFront(&entry{key: key, value: value, expiresAt: exp})
	c.cache[key] = ele
	if c.MaxEntries > 0 && c.ll.Len() > c.MaxEntries {
		c.removeOldestLocked()
	}
}

// Get looks up a key's value from the cache.
func (c *Cache) Get(key Key) (value interface{}, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		return nil, false
	}
	if ele, hit := c.cache[key]; hit {
		ent := ele.Value.(*entry)
		if !ent.expiresAt.IsZero() && time.Now().After(ent.expiresAt) {
			c.removeElementLocked(ele)
			return nil, false
		}
		c.ll.MoveToFront(ele)
		return ent.value, true
	}
	return nil, false
}

// Remove removes the provided key from the cache.
func (c *Cache) Remove(key Key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		return
	}
	if ele, hit := c.cache[key]; hit {
		c.removeElementLocked(ele)
	}
}

// RemoveOldest removes the oldest item from the cache.
func (c *Cache) RemoveOldest() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removeOldestLocked()
}

func (c *Cache) removeOldestLocked() {
	if c.ll == nil {
		return
	}
	if ele := c.ll.Back(); ele != nil {
		c.removeElementLocked(ele)
	}
}

func (c *Cache) removeElementLocked(e *list.Element) {
	c.ll.Remove(e)
	kv := e.Value.(*entry)
	delete(c.cache, kv.key)
	if c.OnEvicted != nil {
		c.OnEvicted(kv.key, kv.value)
	}
}

// Len returns the number of items in the cache.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ll == nil {
		return 0
	}
	return c.ll.Len()
}

// Clear purges all stored items from the cache.
func (c *Cache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.OnEvicted != nil {
		for _, ele := range c.cache {
			kv := ele.Value.(*entry)
			c.OnEvicted(kv.key, kv.value)
		}
	}
	c.ll = list.New()
	c.cache = make(map[Key]*list.Element)
}
