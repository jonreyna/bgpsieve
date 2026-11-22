package irrd_test

import (
	"context"
	"fmt"
	"time"

	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func ExamplePool_QueryBatch() {

	srv, err := irrdtest.NewServer()
	if err != nil {
		panic(err)
	}

	defer func() { _ = srv.Close() }()

	srv.SetFixture("RIPE", "!iAS-ELTEL,1", "AS20597", "AS34102")

	pool := irrd.NewPool(&irrd.PoolConfig{
		MaxIdlePerKey: 4,
		MaxTotalConns: 16,
		DialTimeout:   5 * time.Second,
	})

	defer func() { _ = pool.Close() }()

	// Wrap the pool with per-backend outbound politeness middleware.
	querier := irrd.MiddlewareQuerierPolite(irrd.PoliteConfig{
		RequestsPerSecond: 10,
		Burst:             10,
		MaxConcurrent:     2,
		FailureThreshold:  5,
		OpenDuration:      30 * time.Second,
	})(pool)

	res, err := querier.QueryBatch(context.Background(), &irrd.BatchRequest{
		Backend:  "ripe",
		Addr:     srv.Addr(),
		Sources:  []string{"RIPE"},
		Commands: []string{"!iAS-ELTEL,1"},
	})

	if err != nil {
		panic(err)
	}

	fmt.Println(res[0].Tokens)
	// Output:
	// [AS20597 AS34102]
}
