package irrdtest_test

import (
	"context"
	"slices"
	"testing"

	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestServerRouteObjectsKeyedLikeIRRd4(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	if err := srv.SetRouteObject("RPKI", "descr: no route or origin\n"); err == nil {
		t.Error("SetRouteObject with no route or origin succeeded, want an error")
	}

	for _, reg := range []struct{ source, rpsl string }{
		{"RPKI", "route: 192.0.2.0/24\norigin: AS100\nsource: RPKI\n"},
		{"RPKI", "route6: 2001:db8::/32\norigin: AS200\nsource: RPKI\n"},
		{"RADB", "route: 192.0.2.0/24\norigin: AS300\nsource: RADB\n"},
	} {
		if err := srv.SetRouteObject(reg.source, reg.rpsl); err != nil {
			t.Fatalf("SetRouteObject: %v", err)
		}
	}

	pool := irrd.NewPool(nil)
	t.Cleanup(func() { _ = pool.Close() })

	cases := []struct {
		name       string
		sources    []string
		cmd        string
		wantCode   byte
		wantTokens []string
	}{
		{
			name:       "less_specific_includes_exact",
			sources:    []string{"RPKI"},
			cmd:        "!r192.0.2.0/24,L",
			wantCode:   'A',
			wantTokens: []string{"route:", "192.0.2.0/24", "origin:", "AS100", "source:", "RPKI"},
		},
		{
			name:       "less_specific_covers_longer_prefix",
			sources:    []string{"RPKI"},
			cmd:        "!r2001:db8:1::/48,L",
			wantCode:   'A',
			wantTokens: []string{"route6:", "2001:db8::/32", "origin:", "AS200", "source:", "RPKI"},
		},
		{
			name:     "less_specific_skips_other_sources",
			sources:  []string{"RADB"},
			cmd:      "!r2001:db8:1::/48,L",
			wantCode: 'D',
		},
		{
			name:     "less_specific_without_cover_not_found",
			sources:  []string{"RPKI"},
			cmd:      "!r198.51.100.0/24,L",
			wantCode: 'D',
		},
		{
			name:       "match_by_prefix_and_origin",
			sources:    []string{"RPKI"},
			cmd:        "!mroute,192.0.2.0/24AS100",
			wantCode:   'A',
			wantTokens: []string{"route:", "192.0.2.0/24", "origin:", "AS100", "source:", "RPKI"},
		},
		{
			name:     "match_by_prefix_alone_not_found",
			sources:  []string{"RPKI"},
			cmd:      "!mroute,192.0.2.0/24",
			wantCode: 'D',
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			resps, err := pool.QueryBatch(context.Background(), &irrd.BatchRequest{
				Backend:  "local",
				Addr:     srv.Addr(),
				Sources:  test.sources,
				Commands: []string{test.cmd},
			})
			if err != nil {
				t.Fatalf("QueryBatch(%q) error: %v", test.cmd, err)
			}

			if got := resps[0].Code; got != test.wantCode {
				t.Fatalf("QueryBatch(%q) code = %c, want %c", test.cmd, got, test.wantCode)
			}

			if !slices.Equal(resps[0].Tokens, test.wantTokens) {
				t.Errorf("QueryBatch(%q) tokens = %q, want %q", test.cmd, resps[0].Tokens, test.wantTokens)
			}
		})
	}
}
