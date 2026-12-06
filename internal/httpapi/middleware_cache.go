package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/singleflight"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/radix"
)

type cacheRecorder interface {
	recordOutcome(status CacheStatus)
}

type singleflightOutcome struct {
	entry       *CachedExpansion
	stale       *CachedExpansion
	upstreamErr error
	fromHit     bool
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
				if err := ctx.Err(); err != nil {
					return nil, err
				}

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

	existing, found := getFastCache(ctx, cache, key)
	if found && !bypass && now.Before(existing.ExpiresAt) {
		span.AddEvent("cache.hit")
		recordCacheMetric(cache, cfg, CacheStatusHit, "hit")
		setCacheCallInfo(ctx, CacheStatusHit, existing.Revision)
		return existing.Raw, nil
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if bypass {
		span.AddEvent("cache.bypass_nocache")
	} else {
		span.AddEvent("cache.miss")
	}

	res, shared, err := runDetachedSingleflight(ctx, sfGroup, key, cfg.UpstreamTimeout, func(detachedCtx context.Context) (*singleflightOutcome, error) {
		hit, l2Stale := lookupFreshInsideSingleflight(detachedCtx, cache, key, bypass, nowFn)
		if hit != nil {
			return hit, nil
		}

		raw, expErr := next.Expand(detachedCtx, req)
		if expErr != nil {
			//nolint:nilerr // Carry upstream error and L2 stale entry inside singleflightOutcome for leader and waiters.
			return &singleflightOutcome{stale: l2Stale, upstreamErr: expErr}, nil
		}

		entry := buildCachedExpansion(req, raw, nowFn(), cfg.TTL, cfg.StaleTTL)
		if raw != nil && raw.IRRdQueries > 0 {
			cache.Set(detachedCtx, key, entry)
		}

		return &singleflightOutcome{entry: entry}, nil
	})

	if err != nil {
		return handleUpstreamCacheError(ctx, req, cache, cfg, span, existing, found, nowFn(), err)
	}

	if res.upstreamErr != nil {
		staleEntry := res.stale
		staleFound := staleEntry != nil
		if !staleFound {
			staleEntry = existing
			staleFound = found
		}

		return handleUpstreamCacheError(ctx, req, cache, cfg, span, staleEntry, staleFound, nowFn(), res.upstreamErr)
	}

	recordSingleflightOutcome(ctx, cache, cfg, span, res, shared)
	return res.entry.Raw, nil
}

func lookupFreshInsideSingleflight(
	ctx context.Context,
	cache RawCache,
	key string,
	bypass bool,
	nowFn func() time.Time,
) (*singleflightOutcome, *CachedExpansion) {

	if bypass {
		return nil, nil
	}

	fresh, ok := cache.Get(ctx, key)
	if !ok {
		return nil, nil
	}

	if nowFn().Before(fresh.ExpiresAt) {
		return &singleflightOutcome{entry: fresh, fromHit: true}, nil
	}

	return nil, fresh
}

func recordSingleflightOutcome(
	ctx context.Context,
	cache RawCache,
	cfg *CacheMiddlewareOptions,
	span trace.Span,
	res *singleflightOutcome,
	shared bool,
) {

	switch {
	case res.fromHit:
		span.AddEvent("cache.hit")
		recordCacheMetric(cache, cfg, CacheStatusHit, "hit")
		setCacheCallInfo(ctx, CacheStatusHit, res.entry.Revision)

	case shared:
		span.AddEvent("singleflight.coalesced")
		recordCacheMetric(cache, cfg, CacheStatusCoalesced, "coalesced")
		setCacheCallInfo(ctx, CacheStatusCoalesced, res.entry.Revision)

	default:
		recordCacheMetric(cache, cfg, CacheStatusMiss, "miss")
		setCacheCallInfo(ctx, CacheStatusMiss, res.entry.Revision)
	}
}

func getFastCache(ctx context.Context, cache RawCache, key string) (*CachedExpansion, bool) {

	if lc, ok := cache.(*LayeredCache); ok {
		return lc.getL1(ctx, key)
	}

	return cache.Get(ctx, key)
}

func isStaleEligibleError(err error) bool {

	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}

	if isValidationErr(err) {
		return false
	}

	return !errors.Is(err, ErrLimitExceeded) &&
		!errors.Is(err, expander.ErrInvalidObject) &&
		!errors.Is(err, expander.ErrInvalidQuery) &&
		!errors.Is(err, expander.ErrTooManyASNs) &&
		!errors.Is(err, radix.ErrRangeTooLarge) &&
		!errors.Is(err, irrd.ErrInvalidSource) &&
		!errors.Is(err, irrd.ErrInvalidCommand) &&
		!errors.Is(err, irrd.ErrNoData) &&
		!errors.Is(err, irrd.ErrKeyNotFound) &&
		!errors.Is(err, irrd.ErrPayloadTooLarge)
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

	if found && isStaleEligibleError(err) && (existing.StaleUntil.IsZero() || !now.After(existing.StaleUntil)) {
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
	fn func(detachedCtx context.Context) (*singleflightOutcome, error),
) (*singleflightOutcome, bool, error) {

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

		out, ok := res.Val.(*singleflightOutcome)
		if !ok {
			return nil, res.Shared, fmt.Errorf("unexpected singleflight value type %T", res.Val)
		}

		return out, res.Shared, nil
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
		writeTreeRevision(h, "4", raw.V4)
		writeTreeRevision(h, "6", raw.V6)
		writeASNRevision(h, raw.ASNs)
		writeOriginRevision(h, raw.Origins)
	}

	return hex.EncodeToString(h.Sum(nil)[:12])
}

func writeTreeRevision(w io.Writer, tag string, tree *radix.Tree) {
	if tree == nil {
		return
	}

	for e := range tree.Entries() {
		_, _ = fmt.Fprintf(w, "%s:%s\n", tag, e.Prefix)
	}
}

func writeASNRevision(w io.Writer, set *asn.Set) {
	if set == nil {
		return
	}

	for a := range set.All() {
		_, _ = fmt.Fprintf(w, "a:%d\n", a)
	}
}

func writeOriginRevision(w io.Writer, origins *expander.OriginIndex) {
	if origins == nil {
		return
	}

	for p, info := range origins.All() {
		_, _ = fmt.Fprintf(w, "o:%s:%t:%v\n", p, info.Unknown, info.ASNs)
	}
}

func recordCacheMetric(cache RawCache, cfg *CacheMiddlewareOptions, status CacheStatus, label string) {

	if rec, ok := cache.(cacheRecorder); ok {
		rec.recordOutcome(status)
	}

	if cfg.Metrics != nil && cfg.Metrics.CacheLookups != nil {
		cfg.Metrics.CacheLookups.With("result", label).Add(1)
	}
}
