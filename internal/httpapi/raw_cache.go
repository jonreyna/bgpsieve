package httpapi

import "context"

// RawCache is the minimal 2-method cache backend interface storing immutable
// vendor-agnostic [CachedExpansion] snapshots.
type RawCache interface {
	// Get retrieves a cached expansion by key, returning false when absent.
	Get(ctx context.Context, key string) (*CachedExpansion, bool)
	// Set stores val under key, evicting older entries if bounded.
	Set(ctx context.Context, key string, val *CachedExpansion)
}

// CacheInvalidator is an optional 1-method interface implemented by cache
// backends supporting administrative invalidation (DELETE /v1/cache).
type CacheInvalidator interface {
	// Invalidate removes entries matching filter and returns the removed count.
	Invalidate(ctx context.Context, filter CacheFilter) int
}

// CacheStatsProvider is an optional 1-method interface exposing aggregate cache
// counters for /v1/status and /v1/cache/stats.
type CacheStatsProvider interface {
	// Stats returns a point-in-time snapshot of cache telemetry.
	Stats() CacheStats
}
