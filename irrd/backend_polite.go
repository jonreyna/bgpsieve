package irrd

import (
	"context"
	"errors"
	"sync"
	"time"
)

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
		// If a half-open probe is canceled before finishing, release the probe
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
