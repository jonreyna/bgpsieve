package httpapi

import "context"

// LayeredCache combines a fast in-memory L1 [RawCache] with a persistent L2
// cold-start [RawCache] (such as [GCSCache]), backfilling L1 on L2 hits.
type LayeredCache struct {
	l1 RawCache
	l2 RawCache
}

// NewLayeredCache constructs a two-tier [*LayeredCache]. Either tier may be nil.
func NewLayeredCache(l1, l2 RawCache) *LayeredCache {
	return &LayeredCache{l1: l1, l2: l2}
}

// Get checks L1 first and falls back to L2 on miss, backfilling L1 when found.
func (c *LayeredCache) Get(ctx context.Context, key string) (*CachedExpansion, bool) {

	if c == nil {
		return nil, false
	}

	if val, ok := c.getL1(ctx, key); ok {
		return val, true
	}

	return c.getL2AndBackfill(ctx, key)
}

func (c *LayeredCache) getL1(ctx context.Context, key string) (*CachedExpansion, bool) {

	if c == nil || c.l1 == nil {
		return nil, false
	}

	return c.l1.Get(ctx, key)
}

func (c *LayeredCache) getL2AndBackfill(ctx context.Context, key string) (*CachedExpansion, bool) {

	if c == nil || c.l2 == nil {
		return nil, false
	}

	val, ok := c.l2.Get(ctx, key)
	if !ok {
		return nil, false
	}

	if c.l1 != nil {
		c.l1.Set(ctx, key, val)
	}

	return val, true
}

// Set writes val to both L1 and L2 tiers.
func (c *LayeredCache) Set(ctx context.Context, key string, val *CachedExpansion) {

	if c == nil {
		return
	}

	if c.l1 != nil {
		c.l1.Set(ctx, key, val)
	}

	if c.l2 != nil {
		c.l2.Set(ctx, key, val)
	}
}

// Invalidate delegates administrative cache invalidation to tiers that implement
// [CacheInvalidator] and returns the total removed entry count.
func (c *LayeredCache) Invalidate(ctx context.Context, filter CacheFilter) int {

	if c == nil {
		return 0
	}

	removed := 0
	if inv, ok := c.l1.(CacheInvalidator); ok {
		removed += inv.Invalidate(ctx, filter)
	}

	if inv, ok := c.l2.(CacheInvalidator); ok {
		removed += inv.Invalidate(ctx, filter)
	}

	return removed
}

// Stats returns aggregate telemetry from L1 when it implements [CacheStatsProvider].
func (c *LayeredCache) Stats() CacheStats {

	if c == nil {
		return CacheStats{}
	}

	if sp, ok := c.l1.(CacheStatsProvider); ok {
		return sp.Stats()
	}

	return CacheStats{}
}

func (c *LayeredCache) recordOutcome(status CacheStatus) {

	if c == nil {
		return
	}

	if rec, ok := c.l1.(cacheRecorder); ok {
		rec.recordOutcome(status)
	}
}
