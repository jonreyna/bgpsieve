package expand_test

import (
	"context"
	"net/netip"
	"slices"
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
