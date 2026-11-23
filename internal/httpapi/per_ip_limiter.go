package httpapi

import (
	"container/list"
	"context"
	"sync"

	"github.com/go-kit/kit/endpoint"
	"github.com/go-kit/kit/ratelimit"
	"golang.org/x/time/rate"
)

type ipBucket struct {
	ip      string
	std     *rate.Limiter
	noCache *rate.Limiter
}

// PerIPLimiter enforces bounded per-client-IP token-bucket rate limits for both
// normal requests and Cache-Control: no-cache bypass requests, evicting the
// least-recently-used IP entry when MaxTrackedIPs is reached.
type PerIPLimiter struct {
	mu         sync.Mutex
	stdRPM     int
	noCacheRPM int
	maxTracked int
	order      *list.List
	buckets    map[string]*list.Element
}

// NewPerIPLimiter constructs a bounded [*PerIPLimiter]. A zero RPM disables
// that specific bucket.
func NewPerIPLimiter(stdRPM, noCacheRPM, maxTracked int) *PerIPLimiter {

	if maxTracked <= 0 {
		maxTracked = 10000
	}

	return &PerIPLimiter{
		stdRPM:     stdRPM,
		noCacheRPM: noCacheRPM,
		maxTracked: maxTracked,
		order:      list.New(),
		buckets:    make(map[string]*list.Element),
	}
}

// Allow reports whether a request from ip (optionally requesting noCache) is
// within its token-bucket allowance.
func (l *PerIPLimiter) Allow(ip string, noCache bool) bool {

	if l == nil || (l.stdRPM <= 0 && (!noCache || l.noCacheRPM <= 0)) {
		return true
	}

	if ip == "" {
		ip = "unknown"
	}

	b := l.getOrCreate(ip)
	if noCache && b.noCache != nil && !b.noCache.Allow() {
		return false
	}

	if b.std != nil && !b.std.Allow() {
		return false
	}

	return true
}

// TrackedIPs returns the current number of tracked client IP buckets.
func (l *PerIPLimiter) TrackedIPs() int {

	if l == nil {
		return 0
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	return l.order.Len()
}

func (l *PerIPLimiter) getOrCreate(ip string) *ipBucket {

	l.mu.Lock()
	defer l.mu.Unlock()

	if elem, ok := l.buckets[ip]; ok {
		l.order.MoveToFront(elem)
		if b, bOK := elem.Value.(*ipBucket); bOK {
			return b
		}
	}

	for l.order.Len() >= l.maxTracked {
		oldest := l.order.Back()
		if oldest == nil {
			break
		}

		if oldBucket, bOK := oldest.Value.(*ipBucket); bOK {
			delete(l.buckets, oldBucket.ip)
		}

		l.order.Remove(oldest)
	}

	b := &ipBucket{ip: ip}
	if l.stdRPM > 0 {
		b.std = rate.NewLimiter(rate.Limit(float64(l.stdRPM)/60.0), max(l.stdRPM, 1))
	}

	if l.noCacheRPM > 0 {
		b.noCache = rate.NewLimiter(rate.Limit(float64(l.noCacheRPM)/60.0), max(l.noCacheRPM, 1))
	}

	elem := l.order.PushFront(b)
	l.buckets[ip] = elem
	return b
}

// MiddlewareEndpointRateLimit enforces per-IP token-bucket rate limits on a Go
// kit [endpoint.Endpoint], returning [ratelimit.ErrLimited] on rejection.
func MiddlewareEndpointRateLimit(limiter *PerIPLimiter) endpoint.Middleware {

	return func(next endpoint.Endpoint) endpoint.Endpoint {
		if limiter == nil {
			return next
		}

		return func(ctx context.Context, req any) (any, error) {
			ip := ClientIPFromContext(ctx)
			noCache := isCacheBypass(ctx)
			if !limiter.Allow(ip, noCache) {
				return nil, ratelimit.ErrLimited
			}

			return next(ctx, req)
		}
	}
}
