package irrd

import (
	"context"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestClientSourceChangeReconnectsWithoutBleed(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("RIPE", "!gas20597", "81.9.0.0/24")
	srv.SetFixture("RADB", "!gas20597", "198.51.100.0/24")

	c := NewClient(srv.Addr(), WithSources("RIPE"), WithDialTimeout(2*time.Second))
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	res1, err := c.QueryBatch(ctx, &BatchRequest{
		Sources:  []string{"RIPE"},
		Commands: []string{"!gas20597"},
	})

	if err != nil {
		t.Fatalf("RIPE query: %v", err)
	}

	if len(res1) != 1 || len(res1[0].Tokens) != 1 || res1[0].Tokens[0] != "81.9.0.0/24" {
		t.Fatalf("RIPE tokens = %v, want [81.9.0.0/24]", res1[0].Tokens)
	}

	// Switching sources on the same Client must redial rather than silently
	// reusing the !sRIPE session.
	res2, err := c.QueryBatch(ctx, &BatchRequest{
		Sources:  []string{"RADB"},
		Commands: []string{"!gas20597"},
	})

	if err != nil {
		t.Fatalf("RADB query: %v", err)
	}

	if len(res2) != 1 || len(res2[0].Tokens) != 1 || res2[0].Tokens[0] != "198.51.100.0/24" {
		t.Fatalf("RADB tokens = %v, want [198.51.100.0/24]", res2[0].Tokens)
	}
}

func TestPoolRetriesOnceOnStaleClosedIdleConn(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })
	srv.SetFixture("", "!gas20597", "81.9.0.0/24")

	pool := NewPool(&PoolConfig{
		MaxIdlePerKey: 2,
		MaxTotalConns: 4,
		DialTimeout:   2 * time.Second,
		IOTimeout:     2 * time.Second,
	})

	t.Cleanup(func() { _ = pool.Close() })

	ctx := context.Background()
	// First call populates an idle pooled connection.
	res1, err := pool.QueryBatch(ctx, &BatchRequest{
		Backend:  "mock",
		Addr:     srv.Addr(),
		Commands: []string{"!gas20597"},
	})

	if err != nil || len(res1) != 1 {
		t.Fatalf("first query: res=%v err=%v", res1, err)
	}

	// Force the idle TCP socket closed underneath the pool to simulate a server
	// idle-timeout drop (30-60s on public IRRd servers).
	pool.mu.Lock()
	for _, listSlice := range pool.buckets {
		for _, pc := range listSlice {
			if pc.client.conn != nil {
				_ = pc.client.conn.Close()
			}
		}
	}

	pool.mu.Unlock()

	// Next call must transparently retry once on a fresh dial and succeed.
	res2, err := pool.QueryBatch(ctx, &BatchRequest{
		Backend:  "mock",
		Addr:     srv.Addr(),
		Commands: []string{"!gas20597"},
	})

	if err != nil || len(res2) != 1 || len(res2[0].Tokens) != 1 || res2[0].Tokens[0] != "81.9.0.0/24" {
		t.Fatalf("stale-conn retry failed: res=%v err=%v", res2, err)
	}
}
