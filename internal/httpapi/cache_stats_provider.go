package httpapi

// CacheStatsProvider is an optional 1-method interface exposing aggregate cache
// counters for /v1/status and /v1/cache/stats.
type CacheStatsProvider interface {
	// Stats returns a point-in-time snapshot of cache telemetry.
	Stats() CacheStats
}
