package httpapi

import (
	"container/list"
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/go-kit/kit/endpoint"
	"golang.org/x/time/rate"
)

type ipBucket struct {
	ip      string
	std     *rate.Limiter
	noCache *rate.Limiter
}

// PerIPLimiter enforces bounded per-client-IP token-bucket rate limits for both
// normal requests and Cache-Control: no-cache bypass requests, evicting the
// least-recently-used IP entry when MaxTrackedIPs is reached. IPv6 clients are
// bucketed by /64 prefix to prevent trivial /128 address-rotation bypasses.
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

// Allow reports whether a single request from ip (optionally requesting noCache)
// is within its token-bucket allowance.
func (l *PerIPLimiter) Allow(ip string, noCache bool) bool {
	return l.AllowN(ip, noCache, 1)
}

// AllowN atomically checks and deducts n tokens from the standard bucket (and
// the noCache bucket when noCache is true), cancelling any partial reservation
// if either bucket rejects so scarce noCache tokens are never leaked.
func (l *PerIPLimiter) AllowN(ip string, noCache bool, n int) bool {

	_, ok := l.TakeN(ip, noCache, n)
	return ok
}

// TakeN deducts n tokens exactly like [PerIPLimiter.AllowN]. When it rejects
// the request, wait is how long until both buckets the request draws from
// hold n tokens again, which callers report to clients as Retry-After. A
// request larger than a bucket's burst can never be allowed, so it reports a
// full minute, the time any bucket takes to refill completely.
func (l *PerIPLimiter) TakeN(ip string, noCache bool, n int) (wait time.Duration, ok bool) {

	if l == nil || (l.stdRPM <= 0 && (!noCache || l.noCacheRPM <= 0)) {
		return 0, true
	}

	if n <= 0 {
		n = 1
	}

	key := normalizeRateLimitKey(ip)
	b := l.getOrCreate(key)
	now := time.Now()

	var stdRes, ncRes *rate.Reservation
	if b.std != nil {
		stdRes = b.std.ReserveN(now, n)
	}

	if noCache && b.noCache != nil {
		ncRes = b.noCache.ReserveN(now, n)
	}

	wait = max(reservationWait(stdRes, now), reservationWait(ncRes, now))
	if wait == 0 {
		return 0, true
	}

	for _, res := range []*rate.Reservation{stdRes, ncRes} {
		if res != nil {
			res.CancelAt(now)
		}
	}

	return wait, false
}

// reservationWait returns how long res must wait from now before its tokens
// are available: zero for nil or an immediate reservation, and a minute for a
// reservation that exceeds its bucket's burst.
func reservationWait(res *rate.Reservation, now time.Time) time.Duration {

	switch {
	case res == nil:
		return 0

	case !res.OK():
		return time.Minute

	default:
		return res.DelayFrom(now)
	}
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

func normalizeRateLimitKey(ip string) string {

	if ip == "" {
		return "unknown"
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}

	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}

	return addr.String()
}

type baseTokenChargedKeyType struct{}

func withBaseTokenCharged(ctx context.Context) context.Context {
	return context.WithValue(ctx, baseTokenChargedKeyType{}, true)
}

func isBaseTokenCharged(ctx context.Context) bool {

	v, ok := ctx.Value(baseTokenChargedKeyType{}).(bool)
	return ok && v
}

// MiddlewareEndpointRateLimit enforces per-IP token-bucket rate limits on a Go
// kit [endpoint.Endpoint], returning an error that matches [ratelimit.ErrLimited]
// and carries the client's wait on rejection.
// Unauthenticated batch requests are charged one token per batch item to
// prevent rate-limit amplification.
func MiddlewareEndpointRateLimit(limiter *PerIPLimiter) endpoint.Middleware {

	return func(next endpoint.Endpoint) endpoint.Endpoint {
		if limiter == nil {
			return next
		}

		return func(ctx context.Context, req any) (any, error) {
			ip := ClientIPFromContext(ctx)
			noCache := isCacheBypass(ctx)
			cost := 1
			if breq, ok := req.(*endpointBatchRequest); ok && breq != nil && !breq.isAdmin && len(breq.items) > 1 {
				cost = len(breq.items)
			}

			if isBaseTokenCharged(ctx) {
				cost--
			}

			if cost > 0 {
				if wait, ok := limiter.TakeN(ip, noCache, cost); !ok {
					return nil, &errorRateLimited{retryAfter: wait}
				}
			}

			return next(ctx, req)
		}
	}
}
