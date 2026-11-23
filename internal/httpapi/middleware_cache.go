package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/singleflight"

	"github.com/jonreyna/bgpsieve"
)

type cacheRecorder interface {
	recordOutcome(status CacheStatus)
}

// MiddlewareExpanderCache wraps a [bgpsieve.Expander] with vendor-agnostic
// [RawCache] lookup, stale-if-error fallback, and detached singleflight.DoChan
// coalescing so one caller disconnecting never aborts shared IRRd work.
func MiddlewareExpanderCache(cache RawCache, opts *CacheMiddlewareOptions) bgpsieve.MiddlewareExpander {

	var cfg CacheMiddlewareOptions
	if opts != nil {
		cfg = *opts
	}

	if cfg.UpstreamTimeout <= 0 {
		cfg.UpstreamTimeout = 30 * time.Second
	}

	if cfg.StaleTTL < cfg.TTL {
		cfg.StaleTTL = cfg.TTL
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var sfGroup singleflight.Group

	return func(next bgpsieve.Expander) bgpsieve.Expander {
		return bgpsieve.ExpanderFunc(func(ctx context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			if req == nil {
				return next.Expand(ctx, req)
			}

			if cache == nil || cfg.TTL <= 0 {
				tCtx, cancel := context.WithTimeout(ctx, cfg.UpstreamTimeout)
				defer cancel()
				return next.Expand(tCtx, req)
			}

			return expandWithCache(ctx, req, next, cache, &sfGroup, &cfg, nowFn)
		})
	}
}

func expandWithCache(
	ctx context.Context,
	req *bgpsieve.ExpandRequest,
	next bgpsieve.Expander,
	cache RawCache,
	sfGroup *singleflight.Group,
	cfg *CacheMiddlewareOptions,
	nowFn func() time.Time,
) (*bgpsieve.RawResult, error) {

	key := CacheKey(req)
	now := nowFn()
	bypass := isCacheBypass(ctx)
	span := trace.SpanFromContext(ctx)

	existing, found := cache.Get(ctx, key)
	if found && !bypass && now.Before(existing.ExpiresAt) {
		span.AddEvent("cache.hit")
		recordCacheMetric(cache, cfg, CacheStatusHit, "hit")
		setCacheCallInfo(ctx, CacheStatusHit, existing.Revision)
		return existing.Raw, nil
	}

	if bypass {
		span.AddEvent("cache.bypass_nocache")
	} else {
		span.AddEvent("cache.miss")
	}

	res, shared, err := runDetachedSingleflight(ctx, sfGroup, key, cfg.UpstreamTimeout, func(detachedCtx context.Context) (*CachedExpansion, error) {
		if !bypass {
			if fresh, ok := cache.Get(detachedCtx, key); ok && nowFn().Before(fresh.ExpiresAt) {
				return fresh, nil
			}
		}

		raw, expErr := next.Expand(detachedCtx, req)
		if expErr != nil {
			return nil, expErr
		}

		entry := buildCachedExpansion(req, raw, nowFn(), cfg.TTL, cfg.StaleTTL)
		cache.Set(detachedCtx, key, entry)
		return entry, nil
	})

	if err != nil {
		return handleUpstreamCacheError(ctx, req, cache, cfg, span, existing, found, nowFn(), err)
	}

	if shared {
		span.AddEvent("singleflight.coalesced")
		recordCacheMetric(cache, cfg, CacheStatusCoalesced, "coalesced")
		setCacheCallInfo(ctx, CacheStatusCoalesced, res.Revision)
	} else {
		recordCacheMetric(cache, cfg, CacheStatusMiss, "miss")
		setCacheCallInfo(ctx, CacheStatusMiss, res.Revision)
	}

	return res.Raw, nil
}

func handleUpstreamCacheError(
	ctx context.Context,
	req *bgpsieve.ExpandRequest,
	cache RawCache,
	cfg *CacheMiddlewareOptions,
	span trace.Span,
	existing *CachedExpansion,
	found bool,
	now time.Time,
	err error,
) (*bgpsieve.RawResult, error) {

	if found && (existing.StaleUntil.IsZero() || !now.After(existing.StaleUntil)) {
		span.AddEvent("cache.stale_served")
		recordCacheMetric(cache, cfg, CacheStatusStale, "stale")
		setCacheCallInfo(ctx, CacheStatusStale, existing.Revision)
		if cfg.Logger != nil {
			cfg.Logger.WarnContext(ctx, "served stale cached expansion after upstream error",
				slog.String("backend", req.Backend),
				slog.Any("error", err),
			)
		}

		return existing.Raw, nil
	}

	return nil, err
}

func runDetachedSingleflight(
	ctx context.Context,
	group *singleflight.Group,
	key string,
	timeout time.Duration,
	fn func(detachedCtx context.Context) (*CachedExpansion, error),
) (*CachedExpansion, bool, error) {

	ch := group.DoChan(key, func() (any, error) {
		detachedCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		return fn(detachedCtx)
	})

	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()

	case res := <-ch:
		if res.Err != nil {
			return nil, res.Shared, res.Err
		}

		entry, ok := res.Val.(*CachedExpansion)
		if !ok {
			return nil, res.Shared, fmt.Errorf("unexpected singleflight value type %T", res.Val)
		}

		return entry, res.Shared, nil
	}
}

func buildCachedExpansion(req *bgpsieve.ExpandRequest, raw *bgpsieve.RawResult, now time.Time, ttl, staleTTL time.Duration) *CachedExpansion {

	objs := make([]string, len(req.Objects))
	for i, o := range req.Objects {
		objs[i] = strings.ToUpper(strings.TrimSpace(o))
	}

	return &CachedExpansion{
		Raw:        raw,
		Revision:   computeRawRevision(raw),
		StoredAt:   now.UTC(),
		ExpiresAt:  now.Add(ttl),
		StaleUntil: now.Add(staleTTL),
		Backend:    req.Backend,
		Objects:    objs,
	}
}

func computeRawRevision(raw *bgpsieve.RawResult) string {

	h := sha256.New()
	if raw != nil {
		if raw.V4 != nil {
			for e := range raw.V4.Entries() {
				_, _ = fmt.Fprintf(h, "4:%s\n", e.Prefix)
			}
		}

		if raw.V6 != nil {
			for e := range raw.V6.Entries() {
				_, _ = fmt.Fprintf(h, "6:%s\n", e.Prefix)
			}
		}

		if raw.ASNs != nil {
			for a := range raw.ASNs.All() {
				_, _ = fmt.Fprintf(h, "a:%d\n", a)
			}
		}
	}

	return hex.EncodeToString(h.Sum(nil)[:12])
}

func recordCacheMetric(cache RawCache, cfg *CacheMiddlewareOptions, status CacheStatus, label string) {

	if rec, ok := cache.(cacheRecorder); ok {
		rec.recordOutcome(status)
	}

	if cfg.Metrics != nil && cfg.Metrics.CacheLookups != nil {
		cfg.Metrics.CacheLookups.With("result", label).Add(1)
	}
}
