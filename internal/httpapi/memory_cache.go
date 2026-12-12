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

const defaultMemoryCacheMaxBytes int64 = 128 << 20 // 128 MiB default memory ceiling

// MemoryCache is a concurrency-safe bounded LRU cache storing immutable
// [CachedExpansion] values with TTL, stale-if-error retention, and both entry
// count and approximate memory-byte ceilings.
type MemoryCache struct {
	mu          sync.Mutex
	maxEntries  int
	maxBytes    int64
	curBytes    int64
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

// NewMemoryCache constructs a bounded [*MemoryCache] with a default 128 MiB
// approximate memory ceiling. When maxEntries <= 0, caching is disabled.
func NewMemoryCache(maxEntries int, ttl, staleTTL time.Duration) *MemoryCache {

	if staleTTL < ttl {
		staleTTL = ttl
	}

	return &MemoryCache{
		maxEntries: maxEntries,
		maxBytes:   defaultMemoryCacheMaxBytes,
		ttl:        ttl,
		staleTTL:   staleTTL,
		order:      list.New(),
		items:      make(map[string]*list.Element),
	}
}

// SetMaxBytes overrides the approximate memory-byte budget enforced by c.
// Passing maxBytes <= 0 disables byte-based eviction.
func (cache *MemoryCache) SetMaxBytes(maxBytes int64) {

	if cache == nil {
		return
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.maxBytes = maxBytes
	cache.evictForBudgetLocked(0)
}

// MaxBytes returns the approximate memory-byte budget enforced by c.
func (cache *MemoryCache) MaxBytes() int64 {

	if cache == nil {
		return 0
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.maxBytes
}

// Get retrieves key from the cache, promoting it to MRU when present and not
// past StaleUntil.
func (cache *MemoryCache) Get(_ context.Context, key string) (*CachedExpansion, bool) {

	if cache == nil || cache.maxEntries <= 0 {
		return nil, false
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()

	elem, ok := cache.items[key]
	if !ok {
		return nil, false
	}

	item, ok := elem.Value.(*memoryCacheItem)
	if !ok {
		return nil, false
	}

	if !item.val.StaleUntil.IsZero() && time.Now().After(item.val.StaleUntil) {
		cache.removeElementLocked(elem)
		return nil, false
	}

	cache.order.MoveToFront(elem)
	return item.val, true
}

// Set stores val under key, evicting least-recently-used entries when entry
// count or byte budget is reached. Single entries exceeding half the byte
// budget are skipped to prevent one huge expansion from flushing the cache.
func (cache *MemoryCache) Set(_ context.Context, key string, val *CachedExpansion) {

	if cache == nil || cache.maxEntries <= 0 || val == nil {
		return
	}

	estBytes := estimateCachedBytes(val)

	cache.mu.Lock()
	defer cache.mu.Unlock()

	if cache.maxBytes > 0 && estBytes > cache.maxBytes/2 {
		return
	}

	if elem, ok := cache.items[key]; ok {
		if item, itemOK := elem.Value.(*memoryCacheItem); itemOK {
			cache.curBytes -= item.bytes
			item.val = val
			item.bytes = estBytes
			cache.curBytes += estBytes
		}

		cache.order.MoveToFront(elem)
		cache.evictForBudgetLocked(0)
		return
	}

	cache.evictForBudgetLocked(estBytes)

	elem := cache.order.PushFront(&memoryCacheItem{key: key, val: val, bytes: estBytes})
	cache.items[key] = elem
	cache.curBytes += estBytes
}

// Invalidate removes all entries matching filter and returns the removed count.
func (cache *MemoryCache) Invalidate(_ context.Context, filter CacheFilter) int {

	if cache == nil {
		return 0
	}

	backend := strings.TrimSpace(filter.Backend)
	obj := strings.ToUpper(strings.TrimSpace(filter.Object))

	cache.mu.Lock()
	defer cache.mu.Unlock()

	removed := 0
	for elem := cache.order.Front(); elem != nil; {
		next := elem.Next()
		if item, ok := elem.Value.(*memoryCacheItem); ok && matchesCacheFilter(item.val, backend, obj) {
			cache.removeElementLocked(elem)
			removed++
		}

		elem = next
	}

	if removed > 0 {
		cache.invalidated.Add(int64(removed))
	}

	return removed
}

// Stats returns a point-in-time snapshot of cache telemetry.
func (cache *MemoryCache) Stats() CacheStats {

	if cache == nil {
		return CacheStats{}
	}

	cache.mu.Lock()
	entries := cache.order.Len()
	cache.mu.Unlock()

	return CacheStats{
		Entries:         entries,
		Hits:            cache.hits.Load(),
		Misses:          cache.misses.Load(),
		Coalesced:       cache.coalesced.Load(),
		StaleServed:     cache.staleServed.Load(),
		Evictions:       cache.evictions.Load(),
		Invalidations:   cache.invalidated.Load(),
		TTLSeconds:      int64(cache.ttl.Seconds()),
		StaleTTLSeconds: int64(cache.staleTTL.Seconds()),
	}
}

func (cache *MemoryCache) recordOutcome(status CacheStatus) {

	if cache == nil {
		return
	}

	switch status {
	case CacheStatusHit:
		cache.hits.Add(1)

	case CacheStatusMiss:
		cache.misses.Add(1)

	case CacheStatusCoalesced:
		cache.coalesced.Add(1)

	case CacheStatusStale:
		cache.staleServed.Add(1)
	}
}

func (cache *MemoryCache) evictForBudgetLocked(incomingBytes int64) {

	for cache.order.Len() > 0 && ((incomingBytes > 0 && cache.order.Len() >= cache.maxEntries) ||
		(cache.maxBytes > 0 && cache.curBytes+incomingBytes > cache.maxBytes)) {
		oldest := cache.order.Back()
		if oldest == nil {
			break
		}

		cache.removeElementLocked(oldest)
		cache.evictions.Add(1)
	}
}

func (cache *MemoryCache) removeElementLocked(elem *list.Element) {

	if item, ok := elem.Value.(*memoryCacheItem); ok {
		delete(cache.items, item.key)
		cache.curBytes -= item.bytes
		if cache.curBytes < 0 {
			cache.curBytes = 0
		}
	}

	cache.order.Remove(elem)
}

func estimateCachedBytes(val *CachedExpansion) int64 {

	const (
		baseOverhead   = 256
		bytesPerRoute  = 64
		bytesPerOrigin = 128
	)

	total := int64(baseOverhead)
	if val == nil || val.Raw == nil {
		return total
	}

	if val.Raw.V4 != nil {
		total += int64(val.Raw.V4.Len()) * bytesPerRoute
	}

	if val.Raw.V6 != nil {
		total += int64(val.Raw.V6.Len()) * bytesPerRoute
	}

	if val.Raw.ASNs != nil {
		total += val.Raw.ASNs.AllocatedBytes()
	}

	for _, info := range val.Raw.Origins.All() {
		const (
			asnSize    = 4
			stringSize = 16
		)
		total += bytesPerOrigin + int64(len(info.ASNs))*asnSize
		for _, source := range info.Sources {
			total += int64(len(source)) + stringSize
		}
	}

	return total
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
