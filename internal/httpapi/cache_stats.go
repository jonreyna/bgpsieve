package httpapi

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
