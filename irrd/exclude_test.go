package irrd_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestCanonicalExcludeSets(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		input   []string
		want    string
		wantErr error
	}{
		{name: "empty", input: nil, want: ""},
		{name: "single_lowercased", input: []string{"as-stop"}, want: "AS-STOP"},
		{name: "dedup_and_split_commas", input: []string{"as-a, AS-B", "AS-A", "as-c"}, want: "AS-A,AS-B,AS-C"},
		{name: "reject_control_char", input: []string{"AS-BAD\n!q"}, wantErr: irrd.ErrInvalidCommand},
		{name: "reject_space", input: []string{"AS BAD"}, wantErr: irrd.ErrInvalidCommand},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			got, err := irrd.CanonicalExcludeSets(test.input)
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("CanonicalExcludeSets(%v) err = %v, want %v", test.input, err, test.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("CanonicalExcludeSets(%v) unexpected error: %v", test.input, err)
			}

			if got != test.want {
				t.Fatalf("CanonicalExcludeSets(%v) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestExcludeSetsAndAQueryWireProtocol(t *testing.T) {

	t.Parallel()

	t.Run("exclude_sets_cleared_between_pooled_calls", func(t *testing.T) {

		t.Parallel()

		srv, err := irrdtest.NewServer()
		if err != nil {
			t.Fatalf("start mock irrd: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		srv.SetFixture("", "!iAS-TOP", "AS100", "AS-STOP")
		srv.SetFixture("", "!iAS-STOP", "AS500")
		srv.SetFixture("", "!gas100", "192.0.2.0/24")
		srv.SetFixture("", "!gas500", "198.51.100.0/24")

		pool := irrd.NewPool(nil)
		t.Cleanup(func() { _ = pool.Close() })

		ctx := context.Background()

		// First call excludes AS-STOP.
		resps, err := pool.QueryBatch(ctx, &irrd.BatchRequest{
			Addr:        srv.Addr(),
			ExcludeSets: []string{"AS-STOP"},
			Commands:    []string{"!a4AS-TOP"},
		})
		if err != nil {
			t.Fatalf("QueryBatch with ExcludeSets: %v", err)
		}

		if len(resps) != 1 || !slices.Equal(resps[0].Tokens, []string{"192.0.2.0/24"}) {
			t.Fatalf("got %+v, want [192.0.2.0/24]", resps)
		}

		// Second call on the same pooled connection must NOT inherit AS-STOP exclusion.
		resps, err = pool.QueryBatch(ctx, &irrd.BatchRequest{
			Addr:     srv.Addr(),
			Commands: []string{"!a4AS-TOP"},
		})
		if err != nil {
			t.Fatalf("QueryBatch without ExcludeSets: %v", err)
		}

		if len(resps) != 1 || !slices.Equal(resps[0].Tokens, []string{"192.0.2.0/24", "198.51.100.0/24"}) {
			t.Fatalf("pooled connection leaked !e exclusions: got %+v", resps)
		}

		// Verify !e-lc reports empty after clearing.
		lcResps, err := pool.QueryBatch(ctx, &irrd.BatchRequest{
			Addr:     srv.Addr(),
			Commands: []string{"!e-lc"},
		})
		if err != nil {
			t.Fatalf("!e-lc query: %v", err)
		}

		if len(lcResps) != 1 || lcResps[0].Code != 'C' {
			t.Fatalf("expected empty !e-lc ('C'), got %+v", lcResps)
		}
	})

	t.Run("exclude_unsupported_returns_sentinel_without_tripping_breaker", func(t *testing.T) {

		t.Parallel()

		srv, err := irrdtest.NewServer()
		if err != nil {
			t.Fatalf("start mock irrd: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })
		srv.SetFaults(irrdtest.FaultConfig{DisableEQuery: true})

		client := irrd.NewClient(srv.Addr())
		t.Cleanup(func() { _ = client.Close() })

		polite := irrd.QuerierMiddlewarePolite(irrd.PoliteConfig{
			RequestsPerSecond: 100,
			Burst:             10,
			MaxConcurrent:     4,
			FailureThreshold:  1,
		})(client)

		for range 3 {
			_, qErr := polite.QueryBatch(context.Background(), &irrd.BatchRequest{
				Addr:        srv.Addr(),
				ExcludeSets: []string{"AS-STOP"},
				Commands:    []string{"!iAS-TOP,1"},
			})
			if !errors.Is(qErr, irrd.ErrExcludeUnsupported) {
				t.Fatalf("expected ErrExcludeUnsupported, got %v", qErr)
			}
		}
	})
}
