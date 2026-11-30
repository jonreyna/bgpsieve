package httpapi

import (
	"context"
	"sync"
	"time"
)

const (
	defaultL2AsyncWriteConcurrency = 4
	defaultL2AsyncWriteTimeout     = 10 * time.Second
)

// LayeredCache combines a fast in-memory L1 [RawCache] with a persistent L2
// cold-start [RawCache] (such as [GCSCache]), backfilling L1 on L2 hits and
// performing L2 writes asynchronously under a bounded worker budget.
type LayeredCache struct {
	l1    RawCache
	l2    RawCache
	l2Sem chan struct{}
	l2WG  sync.WaitGroup
}

// NewLayeredCache constructs a two-tier [*LayeredCache]. Either tier may be nil.
func NewLayeredCache(l1, l2 RawCache) *LayeredCache {
	return &LayeredCache{
		l1:    l1,
		l2:    l2,
		l2Sem: make(chan struct{}, defaultL2AsyncWriteConcurrency),
	}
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

// Set writes val to L1 synchronously and schedules a non-blocking, bounded
// background write to L2 so callers never stall on remote object uploads.
func (c *LayeredCache) Set(ctx context.Context, key string, val *CachedExpansion) {

	if c == nil {
		return
	}

	if c.l1 != nil {
		c.l1.Set(ctx, key, val)
	}

	if c.l2 == nil {
		return
	}

	if c.l2Sem == nil {
		c.l2.Set(ctx, key, val)
		return
	}

	select {
	case c.l2Sem <- struct{}{}:
		c.l2WG.Add(1)
		baseCtx := context.WithoutCancel(ctx)
		go func() {
			defer func() {
				<-c.l2Sem
				c.l2WG.Done()
			}()

			writeCtx, cancel := context.WithTimeout(baseCtx, defaultL2AsyncWriteTimeout)
			defer cancel()
			c.l2.Set(writeCtx, key, val)
		}()

	default:
		// Drop background L2 write when upload slots are saturated.
	}
}

// WaitL2 blocks until all in-flight asynchronous L2 writes finish.
func (c *LayeredCache) WaitL2() {

	if c == nil {
		return
	}

	c.l2WG.Wait()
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
