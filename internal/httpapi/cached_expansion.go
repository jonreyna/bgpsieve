package httpapi

import (
	"time"

	"github.com/jonreyna/bgpsieve"
)

// CachedExpansion stores an immutable raw IRR expansion alongside freshness,
// stale-if-error bounds, and invalidation metadata.
type CachedExpansion struct {
	// Raw is the immutable expansion result (cloned by Transformer before mutation).
	Raw *bgpsieve.RawResult
	// Revision is an opaque content/version digest used to derive request ETags.
	Revision string
	// StoredAt is the UTC timestamp when this expansion was stored.
	StoredAt time.Time
	// ExpiresAt is the timestamp after which the entry is no longer fresh.
	ExpiresAt time.Time
	// StaleUntil is the timestamp until which the entry may be served stale on error.
	StaleUntil time.Time
	// Backend is the logical IRRd backend name for targeted invalidation.
	Backend string
	// Objects stores normalized uppercase object identifiers for targeted invalidation.
	Objects []string
}

// CacheFilter scopes targeted cache invalidation for DELETE /v1/cache.
// Empty fields match all entries.
type CacheFilter struct {
	// Backend restricts invalidation to entries from this backend when non-empty.
	Backend string
	// Object restricts invalidation to entries containing this object when non-empty.
	Object string
}

// CacheStats summarizes aggregate cache counters for /v1/status and /v1/cache/stats.
type CacheStats struct {
	// Entries is the current number of stored raw-expansion entries.
	Entries int `json:"entries"`
	// Hits is the total count of fresh cache hits.
	Hits int64 `json:"hits"`
	// Misses is the total count of cache misses triggering upstream expansion.
	Misses int64 `json:"misses"`
	// Coalesced is the count of concurrent requests coalesced via singleflight.
	Coalesced int64 `json:"coalesced"`
	// StaleServed is the count of stale entries served during upstream errors.
	StaleServed int64 `json:"stale_served"`
	// Evictions is the count of entries evicted due to LRU capacity limits.
	Evictions int64 `json:"evictions"`
	// Invalidations is the count of entries explicitly removed via Invalidate.
	Invalidations int64 `json:"invalidations"`
	// TTLSeconds is the configured fresh cache TTL in seconds.
	TTLSeconds int64 `json:"ttl_seconds"`
	// StaleTTLSeconds is the configured stale-if-error TTL in seconds.
	StaleTTLSeconds int64 `json:"stale_ttl_seconds"`
}
