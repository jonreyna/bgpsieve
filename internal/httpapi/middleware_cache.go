package httpapi

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/go-kit/kit/ratelimit"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/singleflight"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expand"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/radix"
)

// ExpanderMiddlewareCache wraps a [bgpsieve.Expander] with vendor-agnostic
// [RawCache] lookup, stale-if-error fallback, and detached singleflight.DoChan
// coalescing so one caller disconnecting never aborts shared IRRd work.
func ExpanderMiddlewareCache(cache RawCache, opts *CacheMiddlewareOptions) bgpsieve.ExpanderMiddleware {

	var cfg CacheMiddlewareOptions
	if opts != nil {
		cfg = *opts
	}

	const defaultUpstreamTimeout = 30 * time.Second

	if cfg.UpstreamTimeout <= 0 {
		cfg.UpstreamTimeout = defaultUpstreamTimeout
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

				if !cfg.allowMiss() {
					return nil, &errorRateLimited{retryAfter: time.Second}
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

	existing, found := cache.Get(ctx, key)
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
		sfGroup = new(singleflight.Group)
		span.AddEvent("cache.bypass_nocache")
	} else {
		span.AddEvent("cache.miss")
	}

	res, shared, err := runDetachedSingleflight(
		ctx, sfGroup, key, cfg.UpstreamTimeout,
		func(detachedCtx context.Context) (*singleflightOutcome, error) {

			detachedCtx, cancel := context.WithCancel(detachedCtx)
			finish, started := cfg.Group.begin(cancel)
			defer finish()
			if !started {
				return nil, context.Canceled
			}

			hit, stale := lookupFreshInsideSingleflight(detachedCtx, cache, key, bypass, nowFn)
			if hit != nil {
				return hit, nil
			}

			if !cfg.allowMiss() {
				return nil, &errorRateLimited{retryAfter: time.Second}
			}

			raw, expErr := next.Expand(detachedCtx, req)
			if expErr != nil {
				// Carry upstream error and stale entry inside singleflightOutcome for leader and waiters.
				return &singleflightOutcome{stale: stale, upstreamErr: expErr}, nil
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
		staleEntry := cmp.Or(res.stale, existing)

		return handleUpstreamCacheError(ctx, req, cache, cfg, span, staleEntry, staleEntry != nil, nowFn(), res.upstreamErr)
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

func isStaleEligibleError(err error) bool {

	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, ratelimit.ErrLimited) {
		return false
	}

	if isValidationErr(err) {
		return false
	}

	return !errors.Is(err, ErrLimitExceeded) &&
		!errors.Is(err, expand.ErrInvalidObject) &&
		!errors.Is(err, expand.ErrInvalidQuery) &&
		!errors.Is(err, expand.ErrTooManyASNs) &&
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
	handler func(detachedCtx context.Context) (*singleflightOutcome, error),
) (*singleflightOutcome, bool, error) {

	//nolint:nonamedreturns // Deferred recovery must return a failure to all waiters.
	char := group.DoChan(key, func() (result any, err error) {

		defer func() {
			if recover() != nil {
				result = nil
				err = fmt.Errorf("%w: background expansion panicked", errUnexpectedValue)
			}
		}()

		detachedCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		return handler(detachedCtx)
	})

	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()

	case res := <-char:
		if res.Err != nil {
			return nil, res.Shared, res.Err
		}

		out, ok := res.Val.(*singleflightOutcome)
		if !ok {
			return nil, res.Shared, fmt.Errorf("%w: unexpected singleflight value type %T", errUnexpectedValue, res.Val)
		}

		return out, res.Shared, nil
	}
}

func buildCachedExpansion(
	req *bgpsieve.ExpandRequest,
	raw *bgpsieve.RawResult,
	now time.Time,
	ttl, staleTTL time.Duration,
) *CachedExpansion {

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

	handler := sha256.New()
	if raw != nil {
		writeTreeRevision(handler, "4", raw.V4)
		writeTreeRevision(handler, "6", raw.V6)
		writeASNRevision(handler, raw.ASNs)
		writeOriginRevision(handler, raw.Origins)
	}

	return hex.EncodeToString(handler.Sum(nil)[:12])
}

func writeTreeRevision(writer io.Writer, tag string, tree *radix.Tree) {

	if tree == nil {
		return
	}

	for e := range tree.Entries() {
		_, _ = fmt.Fprintf(writer, "%s:%s\n", tag, e.Prefix) //nolint:errcheck // sha256 hash.Write never fails
	}
}

func writeASNRevision(writer io.Writer, set *asn.Set) {

	if set == nil {
		return
	}

	for a := range set.All() {
		_, _ = fmt.Fprintf(writer, "a:%d\n", a) //nolint:errcheck // sha256 hash.Write never fails
	}
}

func writeOriginRevision(writer io.Writer, origins *expand.OriginIndex) {

	if origins == nil {
		return
	}

	for p, info := range origins.All() {
		//nolint:errcheck // sha256 hash.Write never fails
		_, _ = fmt.Fprintf(writer, "o:%s:%t:%v\n", p, info.Unknown, info.ASNs)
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
