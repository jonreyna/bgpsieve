package irrd

import (
	"context"
	"errors"
	"sync"
	"time"
)

// MiddlewareQuerier decorates a 1-method [Querier] with cross-cutting behavior
// such as politeness throttling, observability, or logging.
type MiddlewareQuerier func(Querier) Querier

// MiddlewareQuerierPolite wraps a [Querier] with isolated per-backend stdlib
// token-bucket rate limiting, concurrency caps, and a 3-state single-probe
// circuit breaker.
//
// State is keyed by req.Backend (falling back to req.Addr), so an outage or
// burst on one IRRd mirror never trips the breaker or consumes tokens for
// another mirror.
func MiddlewareQuerierPolite(cfg PoliteConfig) MiddlewareQuerier {

	var (
		mu       sync.Mutex
		backends = make(map[string]*backendPolite)
	)

	getBackend := func(name string) *backendPolite {
		mu.Lock()
		defer mu.Unlock()
		bp, ok := backends[name]
		if !ok {
			bp = &backendPolite{
				name: name,
				cfg:  cfg,
				tb:   newTokenBucket(cfg.RequestsPerSecond, cfg.Burst),
				sem:  make(chan struct{}, max(cfg.MaxConcurrent, 1)),
			}

			backends[name] = bp
		}

		return bp
	}

	return func(next Querier) Querier {
		return QuerierFunc(func(ctx context.Context, req *BatchRequest) ([]Response, error) {
			key := ""
			if req != nil {
				key = req.Backend
				if key == "" {
					key = req.Addr
				}
			}

			return getBackend(key).do(ctx, req, next)
		})
	}
}

type backendPolite struct {
	name      string
	cfg       PoliteConfig
	tb        *tokenBucket
	sem       chan struct{}
	mu        sync.Mutex
	failures  int
	state     CircuitState
	openUntil time.Time
	epoch     uint64
}

func (b *backendPolite) do(ctx context.Context, req *BatchRequest, next Querier) ([]Response, error) {

	isProbe, epoch, err := b.beforeCall(ctx)
	if err != nil {
		return nil, err
	}

	completed := false
	defer func() {
		// If a half-open probe is cancelled before finishing, release the probe
		// slot so the next caller can retry without waiting a full OpenDuration.
		if isProbe && !completed {
			b.abortHalfOpen(ctx, epoch)
		}
	}()

	if waitErr := b.tb.wait(ctx, func(c context.Context, w time.Duration) {
		if b.cfg.OnThrottle != nil {
			b.cfg.OnThrottle(c, b.name, w)
		}
	}); waitErr != nil {
		return nil, waitErr
	}

	select {
	case b.sem <- struct{}{}:
		defer func() { <-b.sem }()

	case <-ctx.Done():
		return nil, ctx.Err()
	}

	res, err := next.QueryBatch(ctx, req)
	completed = true
	b.afterCall(ctx, isProbe, epoch, err)
	return res, err
}

func (b *backendPolite) beforeCall(ctx context.Context) (bool, uint64, error) {

	b.mu.Lock()
	var (
		isProbe bool
		epoch   uint64
		notify  *CircuitState
	)

	switch b.state {
	case CircuitOpen:
		if time.Now().Before(b.openUntil) {
			b.mu.Unlock()
			return false, 0, ErrCircuitOpen
		}

		b.state = CircuitHalfOpen
		b.epoch++
		epoch = b.epoch
		isProbe = true
		s := CircuitHalfOpen
		notify = &s

	case CircuitHalfOpen:
		// Single-probe guard: reject concurrent callers while one probe runs.
		b.mu.Unlock()
		return false, 0, ErrCircuitOpen

	case CircuitClosed:
		epoch = b.epoch
	}

	b.mu.Unlock()

	if notify != nil && b.cfg.OnCircuitState != nil {
		b.cfg.OnCircuitState(ctx, b.name, *notify)
	}

	return isProbe, epoch, nil
}

func isClientInputError(err error) bool {
	return errors.Is(err, ErrInvalidSource) ||
		errors.Is(err, ErrInvalidCommand) ||
		errors.Is(err, ErrExcludeUnsupported) ||
		errors.Is(err, ErrNoData) ||
		errors.Is(err, ErrKeyNotFound) ||
		errors.Is(err, ErrPayloadTooLarge)
}

func (b *backendPolite) afterCall(ctx context.Context, isProbe bool, epoch uint64, err error) {

	b.mu.Lock()
	var notify *CircuitState

	switch {
	case err == nil:
		notify = b.recordSuccessLocked(isProbe, epoch)

	case errors.Is(err, context.Canceled) || isClientInputError(err):
		notify = b.releaseHalfOpenLocked(isProbe, epoch)

	default:
		notify = b.recordFailureLocked(isProbe, epoch)
	}

	b.mu.Unlock()

	if notify != nil && b.cfg.OnCircuitState != nil {
		b.cfg.OnCircuitState(ctx, b.name, *notify)
	}
}

func (b *backendPolite) recordSuccessLocked(isProbe bool, epoch uint64) *CircuitState {

	if !isProbe && epoch != b.epoch {
		return nil
	}

	b.failures = 0
	if b.state == CircuitClosed {
		return nil
	}

	b.state = CircuitClosed
	b.epoch++
	s := CircuitClosed
	return &s
}

func (b *backendPolite) releaseHalfOpenLocked(isProbe bool, epoch uint64) *CircuitState {

	if !isProbe || epoch != b.epoch || b.state != CircuitHalfOpen {
		return nil
	}

	b.state = CircuitOpen // openUntil already expired; next caller may probe
	b.epoch++
	s := CircuitOpen
	return &s
}

func (b *backendPolite) recordFailureLocked(isProbe bool, epoch uint64) *CircuitState {

	if epoch != b.epoch {
		return nil
	}

	b.failures++
	if !isProbe && (b.cfg.FailureThreshold <= 0 || b.failures < b.cfg.FailureThreshold) {
		return nil
	}

	b.openUntil = time.Now().Add(b.cfg.OpenDuration)
	if b.state == CircuitOpen {
		return nil
	}

	b.state = CircuitOpen
	b.epoch++
	s := CircuitOpen
	return &s
}

func (b *backendPolite) abortHalfOpen(ctx context.Context, epoch uint64) {

	b.mu.Lock()
	var notify *CircuitState
	if b.state == CircuitHalfOpen && b.epoch == epoch {
		b.state = CircuitOpen
		b.epoch++
		s := CircuitOpen
		notify = &s
	}

	b.mu.Unlock()

	if notify != nil && b.cfg.OnCircuitState != nil {
		b.cfg.OnCircuitState(ctx, b.name, *notify)
	}
}

type tokenBucket struct {
	mu       sync.Mutex
	rate     float64
	burst    float64
	tokens   float64
	lastTime time.Time
}

func newTokenBucket(rps float64, burst int) *tokenBucket {
	b := float64(max(burst, 1))
	return &tokenBucket{rate: rps, burst: b, tokens: b, lastTime: time.Now()}
}

func (tb *tokenBucket) wait(ctx context.Context, onThrottle func(context.Context, time.Duration)) error {

	if tb.rate <= 0 {
		return nil
	}

	for {
		tb.mu.Lock()
		now := time.Now()
		if elapsed := now.Sub(tb.lastTime).Seconds(); elapsed > 0 {
			tb.tokens = min(tb.burst, tb.tokens+elapsed*tb.rate)
			tb.lastTime = now
		}

		if tb.tokens >= 1.0 {
			tb.tokens -= 1.0
			tb.mu.Unlock()
			return nil
		}

		waitDur := max(time.Duration(((1.0-tb.tokens)/tb.rate)*float64(time.Second)), time.Millisecond)
		tb.mu.Unlock()

		if onThrottle != nil {
			onThrottle(ctx, waitDur)
		}

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()

		case <-timer.C:
		}
	}
}
