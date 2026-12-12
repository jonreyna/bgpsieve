package httpapi

import (
	"log/slog"
	"time"

	"golang.org/x/time/rate"

	"github.com/jonreyna/bgpsieve/internal/obs"
)

// CacheMiddlewareOptions configures [ExpanderMiddlewareCache].
type CacheMiddlewareOptions struct {
	// Misses caps uncached expansions across all callers and backends.
	Misses *rate.Limiter
	// Group optionally ties detached work to the server lifetime.
	Group *ExpansionGroup
	// TTL sets the fresh lifetime of newly stored expansions.
	TTL time.Duration
	// StaleTTL sets the maximum age a cached entry may still be served on upstream error.
	StaleTTL time.Duration
	// UpstreamTimeout bounds a detached singleflight upstream IRRd expansion.
	UpstreamTimeout time.Duration
	// Metrics optionally records cache lookup counters (hit, miss, coalesced, stale).
	Metrics *obs.ServiceMetrics
	// Logger optionally logs stale-if-error fallback warnings.
	Logger *slog.Logger
	// Now optionally overrides time.Now for deterministic unit tests.
	Now func() time.Time
}

func (options *CacheMiddlewareOptions) allowMiss() bool {
	return options.Misses == nil || options.Misses.Allow()
}
