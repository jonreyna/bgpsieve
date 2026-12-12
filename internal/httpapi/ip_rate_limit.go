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

const (
	networkMultiplier = 4
	networkBits       = 48
)

// IPRateLimit enforces bounded per-client-IP token-bucket rate limits for both
// normal requests and Cache-Control: no-cache bypass requests, evicting the
// least-recently-used IP entry when MaxTrackedIPs is reached. IPv6 clients are
// share a /64 bucket and a separate /48 allowance of four times that rate.
type IPRateLimit struct {
	mu         sync.Mutex
	stdRPM     int
	noCacheRPM int
	maxTracked int
	order      *list.List
	buckets    map[string]*list.Element
	networks   *IPRateLimit
}

// NewIPRateLimit constructs a bounded [*IPRateLimit]. A zero RPM disables
// that specific bucket.
func NewIPRateLimit(stdRPM, noCacheRPM, maxTracked int) *IPRateLimit {

	if maxTracked <= 0 {
		maxTracked = 10000
	}

	return &IPRateLimit{
		networks: &IPRateLimit{
			stdRPM:     networkMultiplier * stdRPM,
			noCacheRPM: networkMultiplier * noCacheRPM,
			maxTracked: maxTracked,
			order:      list.New(), buckets: make(map[string]*list.Element),
		},
		stdRPM:     stdRPM,
		noCacheRPM: noCacheRPM,
		maxTracked: maxTracked,
		order:      list.New(),
		buckets:    make(map[string]*list.Element),
	}
}

// Allow reports whether a single request from ip (optionally requesting noCache)
// is within its token-bucket allowance.
func (limiter *IPRateLimit) Allow(ip string, noCache bool) bool {
	return limiter.AllowN(ip, noCache, 1)
}

// AllowN atomically checks and deducts n tokens from the standard bucket (and
// the noCache bucket when noCache is true), canceling any partial reservation
// if either bucket rejects so scarce noCache tokens are never leaked.
func (limiter *IPRateLimit) AllowN(ip string, noCache bool, n int) bool {

	_, ok := limiter.TakeN(ip, noCache, n)
	return ok
}

// TakeN deducts n tokens exactly like [IPRateLimit.AllowN]. When it rejects
// the request, wait is how long until both buckets the request draws from
// hold n tokens again, which callers report to clients as Retry-After. A
// request larger than a bucket's burst can never be allowed, so it reports a
// full minute, the time any bucket takes to refill completely.
func (limiter *IPRateLimit) TakeN(addr string, noCache bool, count int) (time.Duration, bool) {

	if limiter == nil || (limiter.stdRPM <= 0 && (!noCache || limiter.noCacheRPM <= 0)) {
		return 0, true
	}

	if count <= 0 {
		count = 1
	}

	key := normalizeRateLimitKey(addr)
	second := limiter.getOrCreate(key)
	var network *ipBucket
	if prefix, err := netip.ParsePrefix(key); err == nil && prefix.Addr().Is6() {
		network = limiter.networks.getOrCreate(netip.PrefixFrom(prefix.Addr(), networkBits).Masked().String())
	}
	now := time.Now()

	var reservations []*rate.Reservation
	var wait time.Duration
	for _, bucket := range []*ipBucket{network, second} {
		if bucket == nil {
			continue
		}
		if bucket.std != nil {
			reservations = append(reservations, bucket.std.ReserveN(now, count))
		}
		if noCache && bucket.noCache != nil {
			reservations = append(reservations, bucket.noCache.ReserveN(now, count))
		}
	}
	for _, res := range reservations {
		wait = max(wait, reservationWait(res, now))
	}
	if wait == 0 {
		return 0, true
	}
	for _, res := range reservations {
		res.CancelAt(now)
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
func (limiter *IPRateLimit) TrackedIPs() int {

	if limiter == nil {
		return 0
	}

	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	return limiter.order.Len()
}

func (limiter *IPRateLimit) getOrCreate(addr string) *ipBucket {

	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	if elem, ok := limiter.buckets[addr]; ok {
		limiter.order.MoveToFront(elem)
		if b, bOK := elem.Value.(*ipBucket); bOK {
			return b
		}
	}

	for limiter.order.Len() >= limiter.maxTracked {
		oldest := limiter.order.Back()
		if oldest == nil {
			break
		}

		if oldBucket, bOK := oldest.Value.(*ipBucket); bOK {
			delete(limiter.buckets, oldBucket.ip)
		}

		limiter.order.Remove(oldest)
	}

	const secondsPerMinute = 60.0

	second := &ipBucket{ip: addr}
	if limiter.stdRPM > 0 {
		second.std = rate.NewLimiter(rate.Limit(float64(limiter.stdRPM)/secondsPerMinute), max(limiter.stdRPM, 1))
	}

	if limiter.noCacheRPM > 0 {
		second.noCache = rate.NewLimiter(rate.Limit(float64(limiter.noCacheRPM)/secondsPerMinute), max(limiter.noCacheRPM, 1))
	}

	elem := limiter.order.PushFront(second)
	limiter.buckets[addr] = elem
	return second
}

func normalizeRateLimitKey(clientIP string) string {

	const ipv6RateLimitPrefixBits = 64

	if clientIP == "" {
		return labelUnknown
	}

	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return clientIP
	}

	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, ipv6RateLimitPrefixBits).Masked().String()
	}

	return addr.String()
}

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
func MiddlewareEndpointRateLimit(limiter *IPRateLimit) endpoint.Middleware {

	return func(next endpoint.Endpoint) endpoint.Endpoint {

		if limiter == nil {
			return next
		}

		return func(ctx context.Context, req any) (any, error) {

			addr := ClientIPFromContext(ctx)
			noCache := isCacheBypass(ctx)
			cost := 1
			if breq, ok := req.(*endpointBatchRequest); ok && breq != nil && !breq.isAdmin && len(breq.items) > 1 {
				cost = len(breq.items)
			}

			if isBaseTokenCharged(ctx) {
				cost--
			}

			if cost > 0 {
				if wait, ok := limiter.TakeN(addr, noCache, cost); !ok {
					return nil, &errorRateLimited{retryAfter: wait}
				}
			}

			return next(ctx, req)
		}
	}
}
