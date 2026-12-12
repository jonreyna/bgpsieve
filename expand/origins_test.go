package expand_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expand"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestOriginAwareExpansion(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("", "!iAS-MULTI,1", "AS100", "AS200")
	srv.SetFixture("", "!iAS-MULTI", "AS100", "AS200")
	srv.SetFixture("", "!gas100", "192.0.2.0/24", "198.51.100.0/24")
	srv.SetFixture("", "!gas200", "192.0.2.0/24", "203.0.113.0/24")
	srv.SetFixture("", "!iRS-TEST,1", "198.51.100.0/24", "203.0.113.128/25")

	pool := irrd.NewPool(nil)
	t.Cleanup(func() { _ = pool.Close() })
	eng := expand.NewEngine(pool)

	t.Run("per_as_expansion_tracks_multiple_origins_and_static_unknown", func(t *testing.T) {

		t.Parallel()

		res, expErr := eng.Expand(context.Background(), &expand.Query{
			Addr:           srv.Addr(),
			Objects:        []string{"AS-MULTI", "198.18.0.0/24"},
			IncludeV4:      true,
			ExpandPrefixes: true,
		})
		if expErr != nil {
			t.Fatalf("Expand error: %v", expErr)
		}

		// 192.0.2.0/24 originated by both AS100 and AS200.
		info, ok := res.Origins.Lookup(netip.MustParsePrefix("192.0.2.0/24"))
		if !ok || info.Unknown || !slices.Equal(info.ASNs, []asn.ASN{100, 200}) {
			t.Fatalf("192.0.2.0/24 origins = %+v (ok=%v), want AS100,AS200", info, ok)
		}

		// 198.18.0.0/24 is static -> origin-unknown with source "static".
		staticInfo, ok := res.Origins.Lookup(netip.MustParsePrefix("198.18.0.0/24"))
		if !ok || !staticInfo.Unknown || len(staticInfo.ASNs) != 0 || !slices.Contains(staticInfo.Sources, expand.OriginSourceStatic) {
			t.Fatalf("static prefix origins = %+v (ok=%v), want unknown static", staticInfo, ok)
		}
	})

	t.Run("require_origins_disables_a_query_shortcut", func(t *testing.T) {

		t.Parallel()

		res, expErr := eng.Expand(context.Background(), &expand.Query{
			Addr:           srv.Addr(),
			Objects:        []string{"AS-MULTI"},
			IncludeV4:      true,
			ExpandPrefixes: true,
			UseAQuery:      true,
			RequireOrigins: true,
		})
		if expErr != nil {
			t.Fatalf("Expand error: %v", expErr)
		}

		info, ok := res.Origins.Lookup(netip.MustParsePrefix("203.0.113.0/24"))
		if !ok || info.Unknown || !slices.Equal(info.ASNs, []asn.ASN{200}) {
			t.Fatalf("RequireOrigins did not populate per-AS origins: %+v (ok=%v)", info, ok)
		}
	})

	t.Run("resolve_unknown_origins_uses_r_o_query", func(t *testing.T) {

		t.Parallel()

		res, expErr := eng.Expand(context.Background(), &expand.Query{
			Addr:                  srv.Addr(),
			Objects:               []string{"RS-TEST"},
			IncludeV4:             true,
			ExpandPrefixes:        true,
			ResolveUnknownOrigins: true,
		})
		if expErr != nil {
			t.Fatalf("Expand error: %v", expErr)
		}

		// 198.51.100.0/24 exists under !gas100, so !r198.51.100.0/24,o resolves AS100.
		resolved, ok := res.Origins.Lookup(netip.MustParsePrefix("198.51.100.0/24"))
		if !ok || resolved.Unknown || !slices.Equal(resolved.ASNs, []asn.ASN{100}) {
			t.Fatalf("resolved route-set prefix = %+v (ok=%v), want AS100 and Unknown=false", resolved, ok)
		}

		// 203.0.113.128/25 has no matching route object -> remains origin-unknown.
		unresolved, ok := res.Origins.Lookup(netip.MustParsePrefix("203.0.113.128/25"))
		if !ok || !unresolved.Unknown || len(unresolved.ASNs) != 0 {
			t.Fatalf("unresolved route-set prefix = %+v (ok=%v), want Unknown=true", unresolved, ok)
		}
	})

	t.Run("origin_index_clone_is_isolated", func(t *testing.T) {

		t.Parallel()

		orig := expand.NewOriginIndex()
		prefix := netip.MustParsePrefix("192.0.2.0/24")
		orig.AddOrigin(prefix, 100, "RIPE")

		cloned := orig.Clone()
		cloned.AddOrigin(prefix, 200, "RADB")
		cloned.Delete(netip.MustParsePrefix("198.51.100.0/24"))

		gotOrig, _ := orig.Lookup(prefix)
		if !slices.Equal(gotOrig.ASNs, []asn.ASN{100}) {
			t.Fatalf("mutating clone affected original: %+v", gotOrig)
		}
	})
}

func TestRootFamilies(t *testing.T) {

	t.Parallel()
	for _, test := range []struct {
		name   string
		v4, v6 bool
	}{
		{"v4", true, false}, {"v6", false, true}, {"both", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			server, err := irrdtest.NewServer()
			if err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() { _ = server.Close() })
			server.SetFixture("RIPE", "!gas101", "192.0.2.0/24")
			server.SetFixture("RADB", "!6as101", "2001:db8::/32")
			pool := irrd.NewPool(nil)
			t.Cleanup(func() { _ = pool.Close() })
			raw, err := expand.NewEngine(pool).Expand(t.Context(), &expand.Query{Addr: server.Addr(), IncludeV4: test.v4, IncludeV6: test.v6, ExpandPrefixes: true, TrackRoots: true, Objects: []string{"RIPE::AS101", "RADB::AS101"}})
			if err != nil {
				t.Fatal(err)
			}

			if slices.Contains(raw.MissingObjects, "RIPE::AS101") == test.v4 || slices.Contains(raw.MissingObjects, "RADB::AS101") == test.v6 {
				t.Errorf("missing %v", raw.MissingObjects)
			}
		})
	}
}

func TestUnknownOriginReplies(t *testing.T) {

	t.Parallel()
	for _, test := range []struct {
		name string
		code byte
		fail bool
	}{
		{"empty", 'C', false}, {"missing", 'D', false}, {"ambiguous", 'E', true}, {"failure", 'F', true},
	} {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			engine := expand.NewEngine(irrd.QuerierFunc(func(context.Context, *irrd.BatchRequest) ([]irrd.Response, error) {
				return []irrd.Response{{Code: test.code}}, nil
			}))
			raw, err := engine.Expand(t.Context(), &expand.Query{Objects: []string{"192.0.2.0/24"}, ExpandPrefixes: true, ResolveUnknownOrigins: true})
			if (err != nil) != test.fail || (test.fail && raw != nil) {
				t.Errorf("raw %v, error %v", raw, err)
			}
		})
	}
}

func TestExpansionChunkCancellation(t *testing.T) {

	t.Parallel()
	for _, count := range []int{999, 1000, 1001} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {

			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			engine := expand.NewEngine(irrd.QuerierFunc(func(_ context.Context, req *irrd.BatchRequest) ([]irrd.Response, error) {

				if len(req.Commands) > 1000 {
					t.Errorf("batch has %d commands", len(req.Commands))
				}

				if count > 1000 {
					cancel()
				}

				replies := make([]irrd.Response, len(req.Commands))
				for i := range replies {
					replies[i].Code = 'D'
				}

				return replies, nil
			}))
			objects := make([]string, count)
			for i := range objects {
				objects[i] = fmt.Sprintf("AS%d", i+1)
			}

			raw, err := engine.Expand(ctx, &expand.Query{Objects: objects, ExpandPrefixes: true, AllowSpecialASNs: true})
			if count > 1000 && (!errors.Is(err, context.Canceled) || raw != nil) {
				t.Fatal("cancellation returned partial output")
			}

			if count <= 1000 && err != nil {
				t.Fatal(err)
			}
		})
	}
}
