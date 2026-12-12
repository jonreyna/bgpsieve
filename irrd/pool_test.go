package irrd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestPoolSourceIsolationReuseAndLRUEviction(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	defer func() { _ = srv.Close() }()

	// Register different fixtures for RIPE vs RADB to prove !s order never bleeds.
	srv.SetFixture("RIPE", "!iAS-SHADOW,1", "AS100")
	srv.SetFixture("RADB", "!iAS-SHADOW,1", "AS200")
	srv.SetFixture("", "!gas1", "192.0.2.0/24")

	var (
		evictMu      sync.Mutex
		evictReasons = make(map[string]int)
		connUpdates  atomic.Int64
	)

	pool := NewPool(&PoolConfig{
		MaxIdlePerKey:   2,
		MaxTotalConns:   3,
		DialTimeout:     5 * time.Second,
		IOTimeout:       5 * time.Second,
		MaxConnLifetime: time.Minute,
		MaxIdleTime:     time.Minute,
		OnEvict: func(_, reason string) {
			evictMu.Lock()
			evictReasons[reason]++
			evictMu.Unlock()
		},
		OnConnectionsChange: func(_ string, _, _ int) {
			connUpdates.Add(1)
		},
	})

	defer func() { _ = pool.Close() }()

	// Empty commands must not dial.
	if res, emptyErr := pool.QueryBatch(context.Background(), &BatchRequest{Addr: srv.Addr()}); emptyErr != nil || res != nil {
		t.Fatalf("empty batch = (%v, %v)", res, emptyErr)
	}

	if srv.ConnectionCount() != 0 {
		t.Fatalf("ConnectionCount = %d after empty batch, want 0", srv.ConnectionCount())
	}

	// Query RIPE,RADB twice -> must reuse 1 connection and return AS100.
	for range 2 {
		res, qErr := pool.QueryBatch(context.Background(), &BatchRequest{
			Backend:  "test",
			Addr:     srv.Addr(),
			Sources:  []string{"RIPE", "RADB"},
			Commands: []string{"!iAS-SHADOW,1"},
		})

		if qErr != nil {
			t.Fatalf("RIPE,RADB query: %v", qErr)
		}

		if !slices.Equal(res[0].Tokens, []string{"AS100"}) {
			t.Fatalf("RIPE,RADB got %v, want [AS100]", res[0].Tokens)
		}
	}

	if srv.ConnectionCount() != 1 {
		t.Fatalf("ConnectionCount = %d after reuse, want 1", srv.ConnectionCount())
	}

	// Query RADB,RIPE -> distinct bucket, must return AS200 (zero !s bleed!).
	res, err := pool.QueryBatch(context.Background(), &BatchRequest{
		Backend:  "test",
		Addr:     srv.Addr(),
		Sources:  []string{"RADB", "RIPE"},
		Commands: []string{"!iAS-SHADOW,1"},
	})

	if err != nil {
		t.Fatalf("RADB,RIPE query: %v", err)
	}

	if !slices.Equal(res[0].Tokens, []string{"AS200"}) {
		t.Fatalf("RADB,RIPE got %v, want [AS200]", res[0].Tokens)
	}

	// Rotate through 8 distinct source permutations with MaxTotalConns=3 to trigger LRU eviction.
	for i := range 8 {
		src := fmt.Sprintf("SRC%d", i)
		_, qErr := pool.QueryBatch(context.Background(), &BatchRequest{
			Backend:  "test",
			Addr:     srv.Addr(),
			Sources:  []string{src},
			Commands: []string{"!gas1"},
		})

		if qErr != nil {
			t.Fatalf("rotated source %s: %v", src, qErr)
		}
	}

	evictMu.Lock()
	lruCount := evictReasons["lru"]
	evictMu.Unlock()
	if lruCount == 0 {
		t.Fatal("expected LRU idle bucket evictions when rotating sources beyond MaxTotalConns")
	}

	if connUpdates.Load() == 0 {
		t.Fatal("expected OnConnectionsChange callbacks")
	}

	if pool.String() == "" {
		t.Fatal("Pool.String() must not be empty")
	}

	// Close rejects subsequent requests.
	if err = pool.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err = pool.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if _, err = pool.QueryBatch(context.Background(), &BatchRequest{Addr: srv.Addr(), Commands: []string{"!gas1"}}); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("QueryBatch after Close err = %v, want ErrPoolClosed", err)
	}
}

func TestPoolConcurrentChurnAndTTLEviction(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	defer func() { _ = srv.Close() }()

	srv.SetFixture("", "!gas1", "192.0.2.0/24")

	var (
		lock     sync.Mutex
		ttlCount int
	)

	pool := NewPool(&PoolConfig{
		MaxIdlePerKey:   2,
		MaxTotalConns:   5,
		MaxConnLifetime: 60 * time.Millisecond,
		MaxIdleTime:     30 * time.Millisecond,
		DisableIdentify: true,
		OnEvict: func(_, reason string) {

			if reason == "ttl" {
				lock.Lock()
				ttlCount++
				lock.Unlock()
			}
		},
	})

	defer func() { _ = pool.Close() }()

	var group sync.WaitGroup
	errCh := make(chan error, 40)

	for gen := range 20 {
		group.Add(1)
		go func(id int) {

			defer group.Done()
			for step := range 4 {
				src := fmt.Sprintf("S%d", (id+step)%8)
				_, qErr := pool.QueryBatch(context.Background(), &BatchRequest{
					Addr:     srv.Addr(),
					Sources:  []string{src},
					Commands: []string{"!gas1"},
				})

				if qErr != nil {
					errCh <- qErr
					return
				}
			}
		}(gen)
	}

	group.Wait()
	close(errCh)

	for qErr := range errCh {
		t.Fatalf("concurrent pool error: %v", qErr)
	}

	// Ensure "S0" is parked idle, sleep past MaxIdleTime, and verify TTL eviction fires cleanly.
	if _, err = pool.QueryBatch(context.Background(), &BatchRequest{
		Addr:     srv.Addr(),
		Sources:  []string{"S0"},
		Commands: []string{"!gas1"},
	}); err != nil {
		t.Fatalf("pre-TTL query: %v", err)
	}

	time.Sleep(45 * time.Millisecond)

	if _, err = pool.QueryBatch(context.Background(), &BatchRequest{
		Addr:     srv.Addr(),
		Sources:  []string{"S0"},
		Commands: []string{"!gas1"},
	}); err != nil {
		t.Fatalf("post-TTL query: %v", err)
	}

	lock.Lock()
	gotTTL := ttlCount
	lock.Unlock()
	if gotTTL == 0 {
		t.Fatal("expected at least one ttl eviction")
	}
}

func TestPoolWaitCancelAndBrokenDiscard(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	defer func() { _ = srv.Close() }()

	srv.SetFixture("", "!gas1", "192.0.2.0/24")

	var errorEvicts atomic.Int64
	pool := NewPool(&PoolConfig{
		MaxIdlePerKey: 1,
		MaxTotalConns: 1,
		OnEvict: func(_, reason string) {
			if reason == "error" {
				errorEvicts.Add(1)
			}
		},
	})

	defer func() { _ = pool.Close() }()

	// Reserve the only slot before starting the waiter. A sleep can let the
	// waiter dial first, turning its timeout into a second broken connection.
	held, _, err := pool.acquire(t.Context(), poolKey{addr: srv.Addr()}, srv.Addr(), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Second caller with short context cancels while waiting for the occupied slot.
	waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	if _, err = pool.QueryBatch(waitCtx, &BatchRequest{
		Addr:     srv.Addr(),
		Commands: []string{"!gas1"},
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter err = %v, want context.DeadlineExceeded", err)
	}

	pool.release(held)
	if errorEvicts.Load() != 0 {
		t.Fatal("the canceled waiter evicted a connection")
	}

	// Inject mid-payload drop to verify broken connection is discarded and next call redials cleanly.
	srv.SetFaults(irrdtest.FaultConfig{DropMidPayload: true})
	if _, err = pool.QueryBatch(context.Background(), &BatchRequest{
		Addr:     srv.Addr(),
		Commands: []string{"!gas1"},
	}); err == nil {
		t.Fatal("expected error on DropMidPayload")
	}

	if errorEvicts.Load() != 1 {
		t.Fatalf("errorEvicts = %d, want 1", errorEvicts.Load())
	}

	srv.SetFaults(irrdtest.FaultConfig{})
	res, err := pool.QueryBatch(context.Background(), &BatchRequest{
		Addr:     srv.Addr(),
		Commands: []string{"!gas1"},
	})

	if err != nil || !slices.Equal(res[0].Tokens, []string{"192.0.2.0/24"}) {
		t.Fatalf("recovery query = (%+v, %v)", res, err)
	}
}

func TestPoolReleaseEdgeCasesAndValidation(t *testing.T) {

	t.Parallel()

	// Nil config defaults + invalid request validation.
	defaultPool := NewPool(nil)
	defer func() { _ = defaultPool.Close() }()

	if _, err := defaultPool.QueryBatch(context.Background(), &BatchRequest{Addr: "", Commands: []string{"!gas1"}}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("empty addr err = %v, want ErrInvalidCommand", err)
	}

	if _, err := defaultPool.QueryBatch(context.Background(), &BatchRequest{Addr: "127.0.0.1:43", Sources: []string{"BAD\nSRC"}, Commands: []string{"!gas1"}}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("bad source err = %v, want ErrInvalidSource", err)
	}

	// Dial failure frees reserved slot and invokes OnConnectionsChange.
	closedSrv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatal(err)
	}

	deadAddr := closedSrv.Addr()
	_ = closedSrv.Close()

	var dialChanges atomic.Int64
	failPool := NewPool(&PoolConfig{
		MaxIdlePerKey: 4,
		MaxTotalConns: 2, // exercises MaxIdlePerKey > MaxTotalConns clamp
		DialTimeout:   200 * time.Millisecond,
		OnConnectionsChange: func(_ string, _, _ int) {
			dialChanges.Add(1)
		},
	})

	defer func() { _ = failPool.Close() }()

	if _, err = failPool.QueryBatch(context.Background(), &BatchRequest{Addr: deadAddr, Commands: []string{"!gas1"}}); err == nil {
		t.Fatal("expected dial error on closed server")
	}

	if dialChanges.Load() == 0 {
		t.Fatal("expected OnConnectionsChange after failed dial")
	}

	// MaxIdlePerKey=1 with 2 concurrent queries triggers "max_idle" eviction on release.
	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = srv.Close() }()

	srv.SetFixture("", "!gas1", "192.0.2.0/24")
	srv.SetFaults(irrdtest.FaultConfig{PipelineDelay: 40 * time.Millisecond})

	var (
		lock    sync.Mutex
		reasons = make(map[string]int)
	)

	pMaxIdle := NewPool(&PoolConfig{
		MaxIdlePerKey:   1,
		MaxTotalConns:   2,
		MaxConnLifetime: 500 * time.Millisecond,
		OnEvict: func(_, reason string) {
			lock.Lock()
			reasons[reason]++
			lock.Unlock()
		},
	})

	defer func() { _ = pMaxIdle.Close() }()

	var group sync.WaitGroup
	for range 2 {
		group.Go(func() {

			_, _ = pMaxIdle.QueryBatch(context.Background(), &BatchRequest{
				Backend:  "test",
				Addr:     srv.Addr(),
				Commands: []string{"!gas1"},
			})
		})
	}

	group.Wait()

	lock.Lock()
	maxIdleEvicts := reasons["max_idle"]
	lock.Unlock()
	if maxIdleEvicts == 0 {
		t.Fatal("expected max_idle eviction when 2 concurrent queries return to MaxIdlePerKey=1 bucket")
	}

	// Lifetime expiration during an in-flight query evicts with "ttl" on release.
	pLifetime := NewPool(&PoolConfig{
		MaxIdlePerKey:   2,
		MaxTotalConns:   2,
		MaxConnLifetime: 20 * time.Millisecond,
		OnEvict: func(_, reason string) {
			lock.Lock()
			reasons[reason]++
			lock.Unlock()
		},
	})

	defer func() { _ = pLifetime.Close() }()

	if _, err = pLifetime.QueryBatch(context.Background(), &BatchRequest{
		Addr:     srv.Addr(),
		Commands: []string{"!gas1"},
	}); err != nil {
		t.Fatalf("lifetime query: %v", err)
	}

	lock.Lock()
	ttlEvicts := reasons["ttl"]
	lock.Unlock()
	if ttlEvicts == 0 {
		t.Fatal("expected ttl eviction on release when MaxConnLifetime elapsed during query")
	}

	// Closing pool while a query is in flight closes returned connection cleanly.
	pCloseRace := NewPool(&PoolConfig{MaxIdlePerKey: 1, MaxTotalConns: 1})
	done := make(chan error, 1)
	go func() {

		_, qErr := pCloseRace.QueryBatch(context.Background(), &BatchRequest{
			Addr:     srv.Addr(),
			Commands: []string{"!gas1"},
		})

		done <- qErr
	}()

	time.Sleep(15 * time.Millisecond)
	_ = pCloseRace.Close()
	if qErr := <-done; qErr != nil {
		t.Fatalf("in-flight query during pool Close failed: %v", qErr)
	}
}

func TestDirectSessionIsolation(t *testing.T) {

	t.Parallel()
	server, err := irrdtest.NewServer()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = server.Close() })
	server.SetFixture("RIPE", "!iAS-ROOT,1", "AS100")
	server.SetFixture("RADB", "!iAS-ROOT,1", "AS200")
	client := NewClient(server.Addr())
	t.Cleanup(func() { _ = client.Close() })
	for _, test := range []struct{ name, want string }{
		{"RIPE", "AS100"}, {"RADB", "AS200"},
	} {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			for range 10 {
				result, queryErr := client.QueryBatch(t.Context(), &BatchRequest{Sources: []string{test.name}, ExcludeSets: []string{"AS-OTHER"}, Commands: []string{"!iAS-ROOT,1"}})
				if queryErr != nil || len(result) != 1 || !slices.Equal(result[0].Tokens, []string{test.want}) {
					t.Fatalf("result=%v err=%v", result, queryErr)
				}
			}
		})
	}
}

func TestIdleReaping(t *testing.T) {

	t.Parallel()
	// A single idle session must expire without any subsequent checkout.
	server, err := irrdtest.NewServer()
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = server.Close() }()
	expired := make(chan string, 1)
	pool := NewPool(&PoolConfig{MaxIdleTime: 10 * time.Millisecond, OnEvict: func(_, reason string) { expired <- reason }})
	defer func() { _ = pool.Close() }()
	_, err = pool.QueryBatch(t.Context(), &BatchRequest{Addr: server.Addr(), Commands: []string{"!gas100"}})
	if err != nil {
		t.Fatal(err)
	}

	select {
	case reason := <-expired:
		if reason != "ttl" {
			t.Fatal(reason)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle connection was retained")
	}
}
