package irrd

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestQuerierChainOrder(t *testing.T) {

	t.Parallel()

	var order []string
	middleware := func(name string) QuerierMiddleware {

		return func(next Querier) Querier {

			return QuerierFunc(func(ctx context.Context, req *BatchRequest) ([]Response, error) {

				order = append(order, name+":before")
				res, err := next.QueryBatch(ctx, req)
				order = append(order, name+":after")
				return res, err
			})
		}
	}

	base := QuerierFunc(func(_ context.Context, _ *BatchRequest) ([]Response, error) {
		order = append(order, "base")
		return []Response{{Code: 'C'}}, nil
	})

	q := QuerierChain(middleware("outer"), middleware("middle"), middleware("inner"))(base)
	if _, err := q.QueryBatch(context.Background(), &BatchRequest{}); err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}

	want := []string{"outer:before", "middle:before", "inner:before", "base", "inner:after", "middle:after", "outer:after"}
	if !slices.Equal(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
}

func TestCircuitStateString(t *testing.T) {

	t.Parallel()

	if CircuitClosed.String() != "closed" ||
		CircuitHalfOpen.String() != "half_open" ||
		CircuitOpen.String() != "open" ||
		CircuitState(99).String() != "unknown" {
		t.Fatal("unexpected CircuitState.String() output")
	}
}

func TestMiddlewareQuerierPoliteCircuitIsolationAndSingleProbe(t *testing.T) {

	t.Parallel()

	var (
		lock        sync.Mutex
		transitions []string
		failRadb    atomic.Bool
		probeGate   = make(chan struct{})
		probeEnter  = make(chan struct{}, 1)
		holdProbe   atomic.Bool
	)

	failRadb.Store(true)

	base := QuerierFunc(func(ctx context.Context, req *BatchRequest) ([]Response, error) {

		if req.Backend == "radb" {
			if holdProbe.Load() {
				select {
				case probeEnter <- struct{}{}:

				default:
				}

				select {
				case <-probeGate:

				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}

			if failRadb.Load() {
				return nil, errors.New("radb unreachable")
			}
		}

		return []Response{{Code: 'C'}}, nil
	})

	query := QuerierMiddlewarePolite(PoliteConfig{
		MaxConcurrent:    4,
		FailureThreshold: 2,
		OpenDuration:     35 * time.Millisecond,
		OnCircuitState: func(_ context.Context, backend string, state CircuitState) {
			lock.Lock()
			transitions = append(transitions, backend+":"+state.String())
			lock.Unlock()
		},
	})(base)

	// 2 consecutive failures trip radb's circuit breaker.
	for range 2 {
		if _, err := query.QueryBatch(context.Background(), &BatchRequest{Backend: "radb"}); err == nil {
			t.Fatal("expected radb failure")
		}
	}

	// radb is now open and fast-fails with ErrCircuitOpen.
	if _, err := query.QueryBatch(context.Background(), &BatchRequest{Backend: "radb"}); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("radb open err = %v, want ErrCircuitOpen", err)
	}

	// Per-backend isolation: ntt remains completely healthy!
	if _, err := query.QueryBatch(context.Background(), &BatchRequest{Backend: "ntt"}); err != nil {
		t.Fatalf("ntt should remain healthy when radb is open, got %v", err)
	}

	// Wait for cool-down; hold the single half-open probe in flight.
	time.Sleep(45 * time.Millisecond)
	failRadb.Store(false)
	holdProbe.Store(true)

	probeDone := make(chan error, 1)
	go func() {
		_, err := query.QueryBatch(context.Background(), &BatchRequest{Backend: "radb"})
		probeDone <- err
	}()

	<-probeEnter

	// While probe is running in CircuitHalfOpen, a concurrent caller MUST be rejected.
	if _, err := query.QueryBatch(context.Background(), &BatchRequest{Backend: "radb"}); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("concurrent half-open caller err = %v, want ErrCircuitOpen", err)
	}

	// Release probe -> succeeds -> transitions CircuitHalfOpen -> CircuitClosed.
	close(probeGate)
	if err := <-probeDone; err != nil {
		t.Fatalf("half-open probe failed: %v", err)
	}

	lock.Lock()
	gotTransitions := slices.Clone(transitions)
	lock.Unlock()

	wantTransitions := []string{"radb:open", "radb:half_open", "radb:closed"}
	if !slices.Equal(gotTransitions, wantTransitions) {
		t.Fatalf("transitions = %v, want %v", gotTransitions, wantTransitions)
	}
}

func TestMiddlewareQuerierPoliteHalfOpenCancelAndThrottle(t *testing.T) {

	t.Parallel()

	var (
		throttleCount atomic.Int64
		fail          atomic.Bool
	)

	fail.Store(true)

	base := QuerierFunc(func(ctx context.Context, _ *BatchRequest) ([]Response, error) {

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if fail.Load() {
			return nil, errors.New("boom")
		}

		return []Response{{Code: 'C'}}, nil
	})

	query := QuerierMiddlewarePolite(PoliteConfig{
		RequestsPerSecond: 100, // fast token refill for snappy tests
		Burst:             1,
		MaxConcurrent:     1,
		FailureThreshold:  1,
		OpenDuration:      25 * time.Millisecond,
		OnThrottle: func(_ context.Context, _ string, _ time.Duration) {
			throttleCount.Add(1)
		},
	})(base)

	// Trip breaker on first failure (uses Addr fallback when Backend is empty).
	if _, err := query.QueryBatch(context.Background(), &BatchRequest{Addr: "whois.radb.net:43"}); err == nil {
		t.Fatal("expected initial failure")
	}

	// Wait past cool-down, then cancel a half-open probe mid-call -> must NOT wedge half-open!
	time.Sleep(35 * time.Millisecond)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := query.QueryBatch(canceledCtx, &BatchRequest{Addr: "whois.radb.net:43"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe err = %v, want context.Canceled", err)
	}

	// Immediately retry with healthy backend -> succeeds without waiting another OpenDuration!
	fail.Store(false)
	if _, err := query.QueryBatch(context.Background(), &BatchRequest{Addr: "whois.radb.net:43"}); err != nil {
		t.Fatalf("post-cancel probe should succeed immediately, got %v", err)
	}

	// Trigger token-bucket throttle by firing 3 rapid calls with Burst=1.
	for range 3 {
		if _, err := query.QueryBatch(context.Background(), &BatchRequest{Addr: "whois.radb.net:43"}); err != nil {
			t.Fatalf("throttled call failed: %v", err)
		}
	}

	if throttleCount.Load() == 0 {
		t.Fatal("expected OnThrottle to be invoked when exceeding Burst=1")
	}

	// Half-open probe failure re-opens circuit for another OpenDuration.
	fail.Store(true)
	if _, err := query.QueryBatch(context.Background(), &BatchRequest{Addr: "whois.radb.net:43"}); err == nil {
		t.Fatal("expected failure to trip breaker")
	}

	time.Sleep(35 * time.Millisecond)

	if _, err := query.QueryBatch(context.Background(), &BatchRequest{Addr: "whois.radb.net:43"}); err == nil {
		t.Fatal("expected half-open probe failure")
	}

	if _, err := query.QueryBatch(context.Background(), &BatchRequest{Addr: "whois.radb.net:43"}); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("expected re-opened circuit ErrCircuitOpen, got %v", err)
	}
}

func TestMiddlewareQuerierPoliteSemaphoreAndThrottleCancel(t *testing.T) {

	t.Parallel()

	gate := make(chan struct{})
	entered := make(chan struct{}, 1)

	base := QuerierFunc(func(ctx context.Context, _ *BatchRequest) ([]Response, error) {

		select {
		case entered <- struct{}{}:

		default:
		}

		select {
		case <-gate:
			return []Response{{Code: 'C'}}, nil

		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	query := QuerierMiddlewarePolite(PoliteConfig{
		RequestsPerSecond: 0.5, // very slow refill to test cancel while waiting for token
		Burst:             1,
		MaxConcurrent:     1,
	})(base)

	// Occupy the single semaphore slot & consume the single burst token.
	firstDone := make(chan error, 1)
	go func() {
		_, err := query.QueryBatch(context.Background(), &BatchRequest{Backend: "slow"})
		firstDone <- err
	}()

	<-entered

	// Caller canceled while waiting on token bucket returns context.DeadlineExceeded.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel1()

	if _, err := query.QueryBatch(ctx1, &BatchRequest{Backend: "slow"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("token wait cancel err = %v, want DeadlineExceeded", err)
	}

	// Also test cancellation while blocked on semaphore (unlimited rate, MaxConcurrent=1).
	qSem := QuerierMiddlewarePolite(PoliteConfig{MaxConcurrent: 1})(base)
	secondDone := make(chan error, 1)
	go func() {
		_, err := qSem.QueryBatch(context.Background(), &BatchRequest{Backend: "sem"})
		secondDone <- err
	}()

	<-entered

	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()

	if _, err := qSem.QueryBatch(ctx2, &BatchRequest{Backend: "sem"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("sem wait cancel err = %v, want DeadlineExceeded", err)
	}

	close(gate)
	if err := <-firstDone; err != nil {
		t.Fatalf("firstDone: %v", err)
	}

	if err := <-secondDone; err != nil {
		t.Fatalf("secondDone: %v", err)
	}
}
