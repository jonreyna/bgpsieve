package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/jonreyna/bgpsieve"
)

// CacheStatus classifies how a raw expansion result was satisfied.
type CacheStatus string

const (
	// CacheStatusMiss indicates a fresh upstream IRRd expansion was performed.
	CacheStatusMiss CacheStatus = "MISS"
	// CacheStatusHit indicates a fresh cached raw expansion was returned.
	CacheStatusHit CacheStatus = "HIT"
	// CacheStatusStale indicates a stale cached entry was served on upstream error.
	CacheStatusStale CacheStatus = "STALE"
	// CacheStatusCoalesced indicates the caller joined an in-flight expansion.
	CacheStatusCoalesced CacheStatus = "COALESCED"
)

// HeaderValue returns the X-Cache response header token ("HIT", "STALE", or "MISS").
func (status CacheStatus) HeaderValue() string {

	switch status {
	case CacheStatusHit:
		return string(CacheStatusHit)

	case CacheStatusStale:
		return string(CacheStatusStale)

	case CacheStatusMiss, CacheStatusCoalesced:
		return string(CacheStatusMiss)

	default:
		return string(CacheStatusMiss)
	}
}

// WithCacheBypass marks ctx so [ExpanderMiddlewareCache] bypasses fresh cache
// lookups (honoring Cache-Control: no-cache) while still populating cache on success.
func WithCacheBypass(ctx context.Context, bypass bool) context.Context {
	return context.WithValue(ctx, cacheBypassKeyType{}, bypass)
}

func isCacheBypass(ctx context.Context) bool {
	v, ok := ctx.Value(cacheBypassKeyType{}).(bool)
	return ok && v
}

func withCacheCallInfo(ctx context.Context) (context.Context, *cacheCallInfo) {
	info := &cacheCallInfo{status: CacheStatusMiss}
	return context.WithValue(ctx, cacheInfoKeyType{}, info), info
}

func setCacheCallInfo(ctx context.Context, status CacheStatus, revision string) {

	if info, ok := ctx.Value(cacheInfoKeyType{}).(*cacheCallInfo); ok && info != nil {
		info.status = status
		info.revision = revision
	}
}

// CacheKey builds a canonical, vendor-agnostic cache key for req so requests
// across different router vendors or aggregation flags share one raw IRRd lookup.
func CacheKey(req *bgpsieve.ExpandRequest) string {

	if req == nil {
		return ""
	}

	sources := slices.Clone(req.Sources)
	for i := range sources {
		sources[i] = strings.ToUpper(strings.TrimSpace(sources[i]))
	}

	objects := slices.Clone(req.Objects)
	for i := range objects {
		objects[i] = strings.ToUpper(strings.TrimSpace(objects[i]))
	}

	slices.Sort(objects)

	stoplist := slices.Clone(req.Stoplist)
	for i := range stoplist {
		stoplist[i] = strings.ToUpper(strings.TrimSpace(stoplist[i]))
	}

	slices.Sort(stoplist)

	backend := req.Backend
	if backend == "" {
		backend = req.Addr
	}

	family := req.AddressFamily
	if family == "" {
		family = bgpsieve.IPv4
	}

	var second strings.Builder
	fmt.Fprintf(
		&second,
		"v2|b=%s|s=%s|af=%s|ep=%t|va=%t|a32=%t|a23=%t|as=%t|ml=%d|md=%d|ma=%d|mr=%d|ro=%t|ru=%t|o=%s|x=%s",
		backend,
		strings.Join(sources, ","),
		family,
		req.ExpandPrefixes,
		req.ValidateASNs,
		req.ASN32,
		req.AllowAS23456,
		req.AllowSpecialASNs,
		req.MaxLen,
		req.MaxDepth,
		req.MaxASNs,
		req.MaxExpandedRangePrefixes,
		req.RequireOrigins,
		req.ResolveUnknownOrigins,
		strings.Join(objects, ","),
		strings.Join(stoplist, ","),
	)

	if req.TrackRoots {
		second.WriteString("|roots")
	}

	sum := sha256.Sum256([]byte(second.String()))
	return hex.EncodeToString(sum[:16])
}
