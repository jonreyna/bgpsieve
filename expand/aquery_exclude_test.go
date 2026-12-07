package expand_test

import (
	"context"
	"slices"
	"testing"

	"github.com/jonreyna/bgpsieve/expand"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestEngineAQueryAndServerExcludeEquivalence(t *testing.T) {

	t.Parallel()

	setup := func(t *testing.T, faults irrdtest.FaultConfig) *irrdtest.Server {

		t.Helper()

		srv, err := irrdtest.NewServer()
		if err != nil {
			t.Fatalf("start mock irrd: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })
		srv.SetFaults(faults)

		srv.SetFixture("", "!iAS-TOP", "AS100", "AS-MID", "AS-STOP")
		srv.SetFixture("", "!iAS-MID", "AS200")
		srv.SetFixture("", "!iAS-STOP", "AS500")
		srv.SetFixture("", "!iAS-TOP,1", "AS100", "AS200", "AS500")
		srv.SetFixture("", "!gas100", "192.0.2.0/24")
		srv.SetFixture("", "!gas200", "198.51.100.0/24")
		srv.SetFixture("", "!gas500", "203.0.113.0/24")
		srv.SetFixture("", "!6as100", "2001:db8:1::/48")
		srv.SetFixture("", "!6as200", "2001:db8:2::/48")
		srv.SetFixture("", "!6as500", "2001:db8:5::/48")
		return srv
	}

	tests := []struct {
		name             string
		faults           irrdtest.FaultConfig
		stoplist         []string
		useAQuery        bool
		useServerExclude bool
		includeV6        bool
		wantV4           []string
		wantV6           []string
		wantQuerySubstr  string
	}{
		{
			name:            "aquery_v4_supported",
			useAQuery:       true,
			wantV4:          []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"},
			wantQuerySubstr: "!a4AS-TOP",
		},
		{
			name:            "aquery_v6_supported",
			useAQuery:       true,
			includeV6:       true,
			wantV6:          []string{"2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:5::/48"},
			wantQuerySubstr: "!a6AS-TOP",
		},
		{
			name:            "aquery_fallback_when_disabled",
			faults:          irrdtest.FaultConfig{DisableAQuery: true},
			useAQuery:       true,
			wantV4:          []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"},
			wantQuerySubstr: "!iAS-TOP,1",
		},
		{
			name:             "aquery_with_server_exclude",
			stoplist:         []string{"AS-STOP"},
			useAQuery:        true,
			useServerExclude: true,
			wantV4:           []string{"192.0.2.0/24", "198.51.100.0/24"},
			wantQuerySubstr:  "!eAS-STOP",
		},
		{
			name:             "server_exclude_fallback_to_bfs_when_disabled",
			faults:           irrdtest.FaultConfig{DisableEQuery: true},
			stoplist:         []string{"AS-STOP"},
			useAQuery:        true,
			useServerExclude: true,
			wantV4:           []string{"192.0.2.0/24", "198.51.100.0/24"},
			wantQuerySubstr:  "!iAS-TOP",
		},
		{
			name:             "per_as_with_server_exclude_only",
			stoplist:         []string{"AS-STOP"},
			useServerExclude: true,
			wantV4:           []string{"192.0.2.0/24", "198.51.100.0/24"},
			wantQuerySubstr:  "!eAS-STOP",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			srv := setup(t, test.faults)
			client := irrd.NewClient(srv.Addr())
			t.Cleanup(func() { _ = client.Close() })

			eng := expand.NewEngine(client)
			res, err := eng.Expand(context.Background(), &expand.Query{
				Addr:             srv.Addr(),
				Objects:          []string{"AS-TOP"},
				Stoplist:         test.stoplist,
				IncludeV4:        !test.includeV6,
				IncludeV6:        test.includeV6,
				ExpandPrefixes:   true,
				UseAQuery:        test.useAQuery,
				UseServerExclude: test.useServerExclude,
			})
			if err != nil {
				t.Fatalf("Expand: %v", err)
			}

			var gotV4 []string
			if res.V4 != nil {
				for e := range res.V4.Entries() {
					gotV4 = append(gotV4, e.Prefix.String())
				}
			}

			if !slices.Equal(gotV4, test.wantV4) {
				t.Fatalf("V4 = %v, want %v", gotV4, test.wantV4)
			}

			var gotV6 []string
			if res.V6 != nil {
				for e := range res.V6.Entries() {
					gotV6 = append(gotV6, e.Prefix.String())
				}
			}

			if !slices.Equal(gotV6, test.wantV6) {
				t.Fatalf("V6 = %v, want %v", gotV6, test.wantV6)
			}

			queries := srv.RecordedQueries()
			if !slices.Contains(queries, test.wantQuerySubstr) {
				t.Fatalf("expected wire command %q in %v", test.wantQuerySubstr, queries)
			}
		})
	}
}
