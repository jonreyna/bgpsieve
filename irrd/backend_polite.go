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

func (polite *backendPolite) do(ctx context.Context, req *BatchRequest, next Querier) ([]Response, error) {

	isProbe, epoch, err := polite.beforeCall(ctx)
	if err != nil {
		return nil, err
	}

	completed := false
	defer func() {

		// If a half-open probe is canceled before finishing, release the probe
		// slot so the next caller can retry without waiting a full OpenDuration.
		if isProbe && !completed {
			polite.abortHalfOpen(ctx, epoch)
		}
	}()

	if waitErr := polite.tb.wait(ctx, func(c context.Context, w time.Duration) {
		if polite.cfg.OnThrottle != nil {
			polite.cfg.OnThrottle(c, polite.name, w)
		}
	}); waitErr != nil {
		return nil, waitErr
	}

	select {
	case polite.sem <- struct{}{}:
		defer func() { <-polite.sem }()

	case <-ctx.Done():
		return nil, ctx.Err()
	}

	res, err := next.QueryBatch(ctx, req)
	completed = true
	polite.afterCall(ctx, isProbe, epoch, err)
	return res, err
}

func (polite *backendPolite) beforeCall(ctx context.Context) (bool, uint64, error) {

	polite.mu.Lock()
	var (
		isProbe bool
		epoch   uint64
		notify  *CircuitState
	)

	switch polite.state {
	case CircuitOpen:
		if time.Now().Before(polite.openUntil) {
			polite.mu.Unlock()
			return false, 0, ErrCircuitOpen
		}

		polite.state = CircuitHalfOpen
		polite.epoch++
		epoch = polite.epoch
		isProbe = true
		s := CircuitHalfOpen
		notify = &s

	case CircuitHalfOpen:
		// Single-probe guard: reject concurrent callers while one probe runs.
		polite.mu.Unlock()
		return false, 0, ErrCircuitOpen

	case CircuitClosed:
		epoch = polite.epoch
	}

	polite.mu.Unlock()

	if notify != nil && polite.cfg.OnCircuitState != nil {
		polite.cfg.OnCircuitState(ctx, polite.name, *notify)
	}

	return isProbe, epoch, nil
}

func (polite *backendPolite) afterCall(ctx context.Context, isProbe bool, epoch uint64, err error) {

	polite.mu.Lock()
	var notify *CircuitState

	switch {
	case err == nil:
		notify = polite.recordSuccessLocked(isProbe, epoch)

	case ctx.Err() != nil || errors.Is(err, context.Canceled) || isClientInputError(err):
		notify = polite.releaseHalfOpenLocked(isProbe, epoch)

	default:
		notify = polite.recordFailureLocked(isProbe, epoch)
	}

	polite.mu.Unlock()

	if notify != nil && polite.cfg.OnCircuitState != nil {
		polite.cfg.OnCircuitState(ctx, polite.name, *notify)
	}
}

func (polite *backendPolite) recordSuccessLocked(isProbe bool, epoch uint64) *CircuitState {

	if !isProbe && epoch != polite.epoch {
		return nil
	}

	polite.failures = 0
	if polite.state == CircuitClosed {
		return nil
	}

	polite.state = CircuitClosed
	polite.epoch++
	s := CircuitClosed
	return &s
}

func (polite *backendPolite) releaseHalfOpenLocked(isProbe bool, epoch uint64) *CircuitState {

	if !isProbe || epoch != polite.epoch || polite.state != CircuitHalfOpen {
		return nil
	}

	polite.state = CircuitOpen // openUntil already expired; next caller may probe
	polite.epoch++
	s := CircuitOpen
	return &s
}

func (polite *backendPolite) recordFailureLocked(isProbe bool, epoch uint64) *CircuitState {

	if epoch != polite.epoch {
		return nil
	}

	polite.failures++
	if !isProbe && (polite.cfg.FailureThreshold <= 0 || polite.failures < polite.cfg.FailureThreshold) {
		return nil
	}

	polite.openUntil = time.Now().Add(polite.cfg.OpenDuration)
	if polite.state == CircuitOpen {
		return nil
	}

	polite.state = CircuitOpen
	polite.epoch++
	s := CircuitOpen
	return &s
}

func (polite *backendPolite) abortHalfOpen(ctx context.Context, epoch uint64) {

	polite.mu.Lock()
	var notify *CircuitState
	if polite.state == CircuitHalfOpen && polite.epoch == epoch {
		polite.state = CircuitOpen
		polite.epoch++
		s := CircuitOpen
		notify = &s
	}

	polite.mu.Unlock()

	if notify != nil && polite.cfg.OnCircuitState != nil {
		polite.cfg.OnCircuitState(ctx, polite.name, *notify)
	}
}
