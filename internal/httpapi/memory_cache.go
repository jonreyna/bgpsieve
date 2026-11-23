package httpapi

import (
	"container/list"
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type memoryCacheItem struct {
	key string
	val *CachedExpansion
}

// MemoryCache is a concurrency-safe bounded LRU cache storing immutable
// [CachedExpansion] values with TTL and stale-if-error retention.
type MemoryCache struct {
	mu          sync.Mutex
	maxEntries  int
	ttl         time.Duration
	staleTTL    time.Duration
	order       *list.List
	items       map[string]*list.Element
	hits        atomic.Int64
	misses      atomic.Int64
	coalesced   atomic.Int64
	staleServed atomic.Int64
	evictions   atomic.Int64
	invalidated atomic.Int64
}

// NewMemoryCache constructs a bounded [*MemoryCache]. When maxEntries <= 0,
// caching is disabled (Set becomes a no-op and Get always misses).
func NewMemoryCache(maxEntries int, ttl, staleTTL time.Duration) *MemoryCache {

	if staleTTL < ttl {
		staleTTL = ttl
	}

	return &MemoryCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		staleTTL:   staleTTL,
		order:      list.New(),
		items:      make(map[string]*list.Element),
	}
}

// Get retrieves key from the cache, promoting it to MRU when present and not
// past StaleUntil.
func (c *MemoryCache) Get(_ context.Context, key string) (*CachedExpansion, bool) {

	if c == nil || c.maxEntries <= 0 {
		return nil, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return nil, false
	}

	item, ok := elem.Value.(*memoryCacheItem)
	if !ok {
		return nil, false
	}

	if !item.val.StaleUntil.IsZero() && time.Now().After(item.val.StaleUntil) {
		c.removeElementLocked(elem)
		return nil, false
	}

	c.order.MoveToFront(elem)
	return item.val, true
}

// Set stores val under key, evicting the least-recently-used entry when full.
func (c *MemoryCache) Set(_ context.Context, key string, val *CachedExpansion) {

	if c == nil || c.maxEntries <= 0 || val == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[key]; ok {
		if item, itemOK := elem.Value.(*memoryCacheItem); itemOK {
			item.val = val
		}

		c.order.MoveToFront(elem)
		return
	}

	for c.order.Len() >= c.maxEntries {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}

		c.removeElementLocked(oldest)
		c.evictions.Add(1)
	}

	elem := c.order.PushFront(&memoryCacheItem{key: key, val: val})
	c.items[key] = elem
}

// Invalidate removes all entries matching filter and returns the removed count.
func (c *MemoryCache) Invalidate(_ context.Context, filter CacheFilter) int {

	if c == nil {
		return 0
	}

	backend := strings.TrimSpace(filter.Backend)
	obj := strings.ToUpper(strings.TrimSpace(filter.Object))

	c.mu.Lock()
	defer c.mu.Unlock()

	removed := 0
	for elem := c.order.Front(); elem != nil; {
		next := elem.Next()
		if item, ok := elem.Value.(*memoryCacheItem); ok && matchesCacheFilter(item.val, backend, obj) {
			c.removeElementLocked(elem)
			removed++
		}

		elem = next
	}

	if removed > 0 {
		c.invalidated.Add(int64(removed))
	}

	return removed
}

// Stats returns a point-in-time snapshot of cache telemetry.
func (c *MemoryCache) Stats() CacheStats {

	if c == nil {
		return CacheStats{}
	}

	c.mu.Lock()
	entries := c.order.Len()
	c.mu.Unlock()

	return CacheStats{
		Entries:         entries,
		Hits:            c.hits.Load(),
		Misses:          c.misses.Load(),
		Coalesced:       c.coalesced.Load(),
		StaleServed:     c.staleServed.Load(),
		Evictions:       c.evictions.Load(),
		Invalidations:   c.invalidated.Load(),
		TTLSeconds:      int64(c.ttl.Seconds()),
		StaleTTLSeconds: int64(c.staleTTL.Seconds()),
	}
}

func (c *MemoryCache) recordOutcome(status CacheStatus) {

	if c == nil {
		return
	}

	switch status {
	case CacheStatusHit:
		c.hits.Add(1)

	case CacheStatusMiss:
		c.misses.Add(1)

	case CacheStatusCoalesced:
		c.coalesced.Add(1)

	case CacheStatusStale:
		c.staleServed.Add(1)
	}
}

func (c *MemoryCache) removeElementLocked(elem *list.Element) {
	if item, ok := elem.Value.(*memoryCacheItem); ok {
		delete(c.items, item.key)
	}

	c.order.Remove(elem)
}

func matchesCacheFilter(entry *CachedExpansion, backend, obj string) bool {

	if entry == nil {
		return true
	}

	if backend != "" && !strings.EqualFold(entry.Backend, backend) {
		return false
	}

	if obj != "" && !slices.Contains(entry.Objects, obj) {
		return false
	}

	return true
}
