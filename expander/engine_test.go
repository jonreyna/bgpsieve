package expander_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
	"github.com/jonreyna/bgpsieve/radix"
)

func collectPrefixes(t *testing.T, tree *radix.Tree) []string {

	t.Helper()
	if tree == nil {
		return nil
	}

	var out []string
	for e := range tree.Entries() {
		out = append(out, e.Prefix.String())
	}

	return out
}

func collectASNs(t *testing.T, set *asn.Set) []asn.ASN {

	t.Helper()
	if set == nil {
		return nil
	}

	var out []asn.ASN
	for a := range set.All() {
		out = append(out, a)
	}

	return out
}

func newTestPoolServer(t *testing.T) (*irrdtest.Server, *expander.Engine) {

	t.Helper()
	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	pool := irrd.NewPool(&irrd.PoolConfig{
		MaxIdlePerKey: 4,
		MaxTotalConns: 16,
		DialTimeout:   2 * time.Second,
	})

	t.Cleanup(func() {
		_ = pool.Close()
		_ = srv.Close()
	})

	return srv, expander.NewEngine(pool)
}

func TestStaticPrefixesZeroDial(t *testing.T) {

	t.Parallel()

	called := false
	failQuerier := irrd.QuerierFunc(func(context.Context, *irrd.BatchRequest) ([]irrd.Response, error) {
		called = true
		return nil, errors.New("unexpected IRRd call")
	})

	t.Run("ipv4_prefixes_and_ranges_nil_querier", func(t *testing.T) {
		t.Parallel()

		eng := expander.NewEngine(nil)
		res, err := eng.Expand(context.Background(), &expander.Query{
			Objects: []string{
				"192.0.2.0/24",
				"198.51.100.1",
				"02.51.252.0/22",
				"10.0.0.0/24^25-25",
				"10.1.0.0/25", // dropped by MaxLen 24? Wait: MaxLen=25 keeps it; /26 dropped below.
				"10.2.0.0/26",
			},
			MaxLen: 25,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		if res.IRRdQueries != 0 {
			t.Fatalf("expected 0 IRRd queries, got %d", res.IRRdQueries)
		}

		if res.V6 != nil {
			t.Fatalf("expected nil V6 tree in IPv4-only mode")
		}

		got := collectPrefixes(t, res.V4)
		want := []string{
			"2.51.252.0/22",
			"10.0.0.0/25",
			"10.0.0.128/25",
			"10.1.0.0/25",
			"192.0.2.0/24",
		}

		if !slices.Equal(got, want) {
			t.Fatalf("V4 prefixes = %v, want %v", got, want)
		}
	})

	t.Run("ipv6_and_mixed_af_no_source_pin_collision", func(t *testing.T) {
		t.Parallel()

		eng := expander.NewEngine(failQuerier)
		res, err := eng.Expand(context.Background(), &expander.Query{
			IncludeV4: true,
			IncludeV6: true,
			Objects: []string{
				"192.0.2.0/24",
				"2001:db8::/32",
				"::1",
				"cafe::1/128",
				"2001:db8:1::/48^49",
			},
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		if called || res.IRRdQueries != 0 {
			t.Fatalf("expected zero IRRd dials, called=%v queries=%d", called, res.IRRdQueries)
		}

		wantV4 := []string{"192.0.2.0/24"}
		if got := collectPrefixes(t, res.V4); !slices.Equal(got, wantV4) {
			t.Fatalf("V4 = %v, want %v", got, wantV4)
		}

		wantV6 := []string{
			"::1/128",
			"2001:db8::/32",
			"2001:db8:1::/49",
			"2001:db8:1:8000::/49",
			"cafe::1/128",
		}

		if got := collectPrefixes(t, res.V6); !slices.Equal(got, wantV6) {
			t.Fatalf("V6 = %v, want %v", got, wantV6)
		}
	})

	t.Run("direct_asn_without_prefix_or_validation_zero_dial", func(t *testing.T) {
		t.Parallel()

		eng := expander.NewEngine(failQuerier)
		res, err := eng.Expand(context.Background(), &expander.Query{
			Objects:        []string{"AS20597", "as3.10"},
			ExpandPrefixes: false,
			ValidateASNs:   false,
			ASN32:          true,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		if called || res.IRRdQueries != 0 {
			t.Fatalf("expected zero IRRd calls")
		}

		want := []asn.ASN{20597, 196618}
		if got := collectASNs(t, res.ASNs); !slices.Equal(got, want) {
			t.Fatalf("ASNs = %v, want %v", got, want)
		}
	})
}

func TestValidationAndClassificationErrors(t *testing.T) {

	t.Parallel()

	eng := expander.NewEngine(nil)

	t.Run("invalid_queries", func(t *testing.T) {
		t.Parallel()

		if _, err := eng.Expand(context.Background(), nil); !errors.Is(err, expander.ErrInvalidQuery) {
			t.Fatalf("nil query err = %v, want ErrInvalidQuery", err)
		}

		if _, err := eng.Expand(context.Background(), &expander.Query{MaxDepth: -1}); !errors.Is(err, expander.ErrInvalidQuery) {
			t.Fatalf("negative MaxDepth err = %v, want ErrInvalidQuery", err)
		}

		if _, err := eng.Expand(context.Background(), &expander.Query{MaxASNs: -1}); !errors.Is(err, expander.ErrInvalidQuery) {
			t.Fatalf("negative MaxASNs err = %v, want ErrInvalidQuery", err)
		}

		res, err := eng.Expand(context.Background(), &expander.Query{})
		if err != nil {
			t.Fatalf("empty query unexpected err: %v", err)
		}

		if res.ASNs.Len() != 0 || res.V4.Len() != 0 {
			t.Fatalf("expected empty result for empty query")
		}
	})

	t.Run("nil_querier_when_irrd_needed", func(t *testing.T) {
		t.Parallel()

		_, err := eng.Expand(context.Background(), &expander.Query{
			Objects: []string{"AS-ELTEL"},
		})

		if !errors.Is(err, expander.ErrNilQuerier) {
			t.Fatalf("err = %v, want ErrNilQuerier", err)
		}
	})

	t.Run("invalid_objects_and_injection", func(t *testing.T) {
		t.Parallel()

		badObjects := []string{
			"",
			"AS-FOO\n!q",
			"AS-FOO\r!q",
			"AS-FOO bar",
			"AS-FOO\x7f",
			"AS-",
			"RS-",
			"AS0",
			"ASfoo",
			"AS20597:UNKNOWN",
			"AS20597:AS-",
			"AS20597:RS-",
			"::AS-ELTEL",
			"A:B::AS-ELTEL",
			"RIPE::",
			"RIPE::192.0.2.0/24",
			"RIPE::FOOBAR",
			"not-a-prefix",
			"2001:db8::/32",      // IPv6 in IPv4-only query
			"2001:db8::/32^48",   // IPv6 range in IPv4-only query
			"192.0.2.0/24^bad",   // malformed range
			"not-a-prefix^25-26", // bad base prefix in range
			"192.0.2.0/24^16-20", // min < base masklen
			"192.0.2.0/24^25-33", // max > 32
			"RIPE!BAD::AS-ELTEL", // invalid source char
		}

		for _, obj := range badObjects {
			_, err := eng.Expand(context.Background(), &expander.Query{
				Objects: []string{obj},
			})

			if !errors.Is(err, expander.ErrInvalidObject) {
				t.Errorf("object %q: err = %v, want ErrInvalidObject", obj, err)
			}
		}

		// IPv4 prefix in IPv6-only query.
		_, err := eng.Expand(context.Background(), &expander.Query{
			IncludeV6: true,
			Objects:   []string{"192.0.2.0/24"},
		})

		if !errors.Is(err, expander.ErrInvalidObject) || !errors.Is(err, radix.ErrFamilyMismatch) {
			t.Fatalf("v4 in v6-only err = %v, want ErrInvalidObject wrapping ErrFamilyMismatch", err)
		}

		// Invalid stoplist entry.
		_, err = eng.Expand(context.Background(), &expander.Query{
			Objects:  []string{"192.0.2.0/24"},
			Stoplist: []string{"AS-BAD\n!q"},
		})

		if !errors.Is(err, expander.ErrInvalidObject) {
			t.Fatalf("bad stoplist err = %v, want ErrInvalidObject", err)
		}
	})

	t.Run("static_range_too_large", func(t *testing.T) {
		t.Parallel()

		_, err := eng.Expand(context.Background(), &expander.Query{
			Objects:                  []string{"10.0.0.0/8^24-24"},
			MaxExpandedRangePrefixes: 100,
		})

		if !errors.Is(err, radix.ErrRangeTooLarge) {
			t.Fatalf("err = %v, want ErrRangeTooLarge", err)
		}
	})
}

func TestFastPathASSetAndRouteExpansion(t *testing.T) {

	t.Parallel()

	srv, eng := newTestPoolServer(t)
	srv.SetFixture("", "!iAS-ELTEL,1", "AS20597", "AS34102", "ANY", "AS0", "ASbad", "GARBAGE")
	srv.SetFixture("", "!iAS20597:AS-CUSTOMERS,1", "AS34102", "AS196618")
	srv.SetFixture("", "!gas20597", "192.0.2.0/24", "198.51.100.0/25", "bad-prefix", "2001:db8::/32")
	srv.SetFixture("", "!gas34102", "203.0.113.0/24^24-25")
	srv.SetFixture("", "!gas196618", "198.18.0.0/24")

	res, err := eng.Expand(context.Background(), &expander.Query{
		Addr:           srv.Addr(),
		Objects:        []string{"AS-ELTEL", "as-eltel", "AS20597:AS-CUSTOMERS", "AS-MISSING"},
		ExpandPrefixes: true,
		ASN32:          false, // ExpandPrefixes=true still keeps 4-byte ASN196618 directly.
		MaxLen:         24,
	})

	if err != nil {
		t.Fatalf("Expand failed: %v", err)
	}

	wantASNs := []asn.ASN{20597, 34102, 196618}
	if got := collectASNs(t, res.ASNs); !slices.Equal(got, wantASNs) {
		t.Fatalf("ASNs = %v, want %v", got, wantASNs)
	}

	// 198.51.100.0/25 dropped by MaxLen=24; 203.0.113.0/24^24-25 clamped to /24.
	wantV4 := []string{
		"192.0.2.0/24",
		"198.18.0.0/24",
		"203.0.113.0/24",
	}

	if got := collectPrefixes(t, res.V4); !slices.Equal(got, wantV4) {
		t.Fatalf("V4 = %v, want %v", got, wantV4)
	}

	if res.BFSWaves != 0 {
		t.Fatalf("expected 0 BFSWaves on fast path, got %d", res.BFSWaves)
	}

	// 3 unique AS-SETs (!iAS-ELTEL,1, !iAS20597:AS-CUSTOMERS,1, !iAS-MISSING,1) + 3 !gas queries = 6.
	if res.IRRdQueries != 6 {
		t.Fatalf("IRRdQueries = %d, want 6", res.IRRdQueries)
	}

	// Verify deduplication: "!iAS-ELTEL,1" sent once, "!ias-eltel,1" not sent.
	recorded := srv.RecordedQueries()
	eltelCount := 0
	for _, q := range recorded {
		if strings.EqualFold(q, "!iAS-ELTEL,1") {
			eltelCount++
		}
	}

	if eltelCount != 1 {
		t.Fatalf("expected !iAS-ELTEL,1 once, got %d in %v", eltelCount, recorded)
	}
}

func TestBFSDepthLimitCyclesAndStoplist(t *testing.T) {

	t.Parallel()

	srv, eng := newTestPoolServer(t)
	srv.SetFixture("", "!iAS-ROOT", "AS100", "AS-L1", "AS-STOPPED", "AS200", "ANY", "AS0", "ASbad", "JUNK")
	srv.SetFixture("", "!iAS-L1", "AS300", "AS-L2", "AS-ROOT", "AS-L1", "AS196618", "AS3.11")
	srv.SetFixture("", "!iAS-L2", "AS400", "AS-L3")
	srv.SetFixture("", "!iAS-L3", "AS500")
	srv.SetFixture("", "!iAS-STOPPED", "AS999")
	srv.SetFixture("", "!iAS-EMPTY")

	t.Run("max_depth_1", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:     srv.Addr(),
			Objects:  []string{"AS-ROOT", "AS-EMPTY", "AS-NOTFOUND"},
			MaxDepth: 1,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		want := []asn.ASN{100, 200}
		if got := collectASNs(t, res.ASNs); !slices.Equal(got, want) {
			t.Fatalf("ASNs = %v, want %v", got, want)
		}

		if res.BFSWaves != 1 {
			t.Fatalf("BFSWaves = %d, want 1", res.BFSWaves)
		}
	})

	t.Run("max_depth_2_with_stoplist_and_asdot_stop", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:     srv.Addr(),
			Objects:  []string{"AS-ROOT", "as-root", "AS-STOPPED"},
			Stoplist: []string{"as-stopped", "as200", "AS3.10", "AS196619"}, // AS3.10 == 196618, AS3.11 == 196619
			MaxDepth: 2,
			ASN32:    true,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		want := []asn.ASN{100, 300}
		if got := collectASNs(t, res.ASNs); !slices.Equal(got, want) {
			t.Fatalf("ASNs = %v, want %v", got, want)
		}

		if res.BFSWaves != 2 {
			t.Fatalf("BFSWaves = %d, want 2", res.BFSWaves)
		}

		// Stopped: root AS-STOPPED, child AS-STOPPED, AS200, AS196618 (via AS3.10), AS3.11 (via AS196619).
		if res.StoplistSkipped != 5 {
			t.Fatalf("StoplistSkipped = %d, want 5", res.StoplistSkipped)
		}
	})

	t.Run("unlimited_depth_with_cycles_and_stoplist", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:     srv.Addr(),
			Objects:  []string{"AS-ROOT"},
			Stoplist: []string{"AS-STOPPED"},
			MaxDepth: 0,
			ASN32:    true,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		want := []asn.ASN{100, 200, 300, 400, 500, 196618, 196619}
		if got := collectASNs(t, res.ASNs); !slices.Equal(got, want) {
			t.Fatalf("ASNs = %v, want %v", got, want)
		}

		if res.BFSWaves != 4 {
			t.Fatalf("BFSWaves = %d, want 4", res.BFSWaves)
		}
	})

	t.Run("all_roots_stopped_zero_queries", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:     srv.Addr(),
			Objects:  []string{"RIPE::AS-ROOT"},
			Stoplist: []string{"RIPE::AS-ROOT"},
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		if res.IRRdQueries != 0 || res.StoplistSkipped != 1 {
			t.Fatalf("queries=%d skipped=%d, want 0 and 1", res.IRRdQueries, res.StoplistSkipped)
		}
	})
}

func TestSourcePinningAndPrecedence(t *testing.T) {

	t.Parallel()

	srv, eng := newTestPoolServer(t)
	srv.SetFixture("RIPE", "!iAS-SHARED,1", "AS100")
	srv.SetFixture("RADB", "!iAS-SHARED,1", "AS200")
	srv.SetFixture("RIPE", "!iAS-SHARED", "AS100", "AS-CHILD")
	srv.SetFixture("RADB", "!iAS-CHILD", "AS300")
	srv.SetFixture("RIPE", "!iAS-CHILD", "AS999")
	srv.SetFixture("RIPE", "!gas100", "192.0.2.0/24")
	srv.SetFixture("RADB", "!gas100", "198.51.100.0/24")
	srv.SetFixture("RIPE", "!gas200", "203.0.113.0/24")
	srv.SetFixture("RADB", "!gas200", "198.18.0.0/24")
	srv.SetFixture("RIPE", "!iRS-LOCAL,1", "10.10.0.0/16")
	srv.SetFixture("RADB", "!iRS-LOCAL,1", "10.20.0.0/16")

	t.Run("fast_path_source_pin_as_set_asn_and_rset", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:           srv.Addr(),
			Sources:        []string{"RADB"},
			Objects:        []string{"RIPE::AS-SHARED", "RIPE::AS20597", "RIPE::RS-LOCAL", "AS200"},
			ExpandPrefixes: true,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		if res.SourcePins != 3 {
			t.Fatalf("SourcePins = %d, want 3", res.SourcePins)
		}

		// RIPE::AS-SHARED resolves AS100; AS100 routes come from default source RADB (198.51.100.0/24).
		// Unpinned AS200 routes come from RADB (198.18.0.0/24).
		// RIPE::RS-LOCAL resolves from RIPE (10.10.0.0/16).
		wantV4 := []string{
			"10.10.0.0/16",
			"198.18.0.0/24",
			"198.51.100.0/24",
		}

		if got := collectPrefixes(t, res.V4); !slices.Equal(got, wantV4) {
			t.Fatalf("V4 = %v, want %v", got, wantV4)
		}
	})

	t.Run("pinned_asn_uses_pinned_source", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:           srv.Addr(),
			Sources:        []string{"RADB"},
			Objects:        []string{"RIPE::AS100"},
			ExpandPrefixes: true,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		wantV4 := []string{"192.0.2.0/24"}
		if got := collectPrefixes(t, res.V4); !slices.Equal(got, wantV4) {
			t.Fatalf("V4 = %v, want %v", got, wantV4)
		}
	})

	t.Run("bfs_wave0_pinned_child_uses_default_sources", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:     srv.Addr(),
			Sources:  []string{"RADB"},
			Objects:  []string{"RIPE::AS-SHARED"},
			MaxDepth: 2,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		// Wave 0 queries RIPE -> AS100 + AS-CHILD; Wave 1 queries RADB -> AS300 (not RIPE's AS999).
		wantASNs := []asn.ASN{100, 300}
		if got := collectASNs(t, res.ASNs); !slices.Equal(got, wantASNs) {
			t.Fatalf("ASNs = %v, want %v", got, wantASNs)
		}
	})
}

func TestASNFilteringPoliciesAndMaxASNs(t *testing.T) {

	t.Parallel()

	srv, eng := newTestPoolServer(t)
	srv.SetFixture("", "!iAS-MIXED,1",
		"AS100",
		"AS23456",
		"AS64496",
		"AS64512",
		"AS65535",
		"AS65536",
		"AS196618",
		"AS4200000001",
		"AS4294967295",
	)
	srv.SetFixture("", "!iAS-BFS", "AS100", "AS200", "AS300")

	t.Run("aspath_without_asn32_maps_4byte_to_23456", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:           srv.Addr(),
			Objects:        []string{"AS-MIXED"},
			ExpandPrefixes: false,
			ASN32:          false,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		want := []asn.ASN{100, asn.TransitionASN}
		if got := collectASNs(t, res.ASNs); !slices.Equal(got, want) {
			t.Fatalf("ASNs = %v, want %v", got, want)
		}
	})

	t.Run("asn32_enabled_drops_23456_and_special", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:    srv.Addr(),
			Objects: []string{"AS-MIXED"},
			ASN32:   true,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		want := []asn.ASN{100, 196618}
		if got := collectASNs(t, res.ASNs); !slices.Equal(got, want) {
			t.Fatalf("ASNs = %v, want %v", got, want)
		}
	})

	t.Run("allow_23456_and_special", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:             srv.Addr(),
			Objects:          []string{"AS-MIXED"},
			ASN32:            true,
			AllowAS23456:     true,
			AllowSpecialASNs: true,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		want := []asn.ASN{100, 23456, 64496, 64512, 65535, 65536, 196618, 4200000001, 4294967295}
		if got := collectASNs(t, res.ASNs); !slices.Equal(got, want) {
			t.Fatalf("ASNs = %v, want %v", got, want)
		}
	})

	t.Run("max_asns_direct_fast_and_bfs", func(t *testing.T) {
		t.Parallel()

		if _, err := eng.Expand(context.Background(), &expander.Query{
			Objects: []string{"AS100", "AS200", "AS300"},
			MaxASNs: 2,
		}); !errors.Is(err, expander.ErrTooManyASNs) {
			t.Fatalf("direct MaxASNs err = %v, want ErrTooManyASNs", err)
		}

		if _, err := eng.Expand(context.Background(), &expander.Query{
			Addr:    srv.Addr(),
			Objects: []string{"AS-MIXED"},
			ASN32:   true,
			MaxASNs: 1,
		}); !errors.Is(err, expander.ErrTooManyASNs) {
			t.Fatalf("fast MaxASNs err = %v, want ErrTooManyASNs", err)
		}

		if _, err := eng.Expand(context.Background(), &expander.Query{
			Addr:     srv.Addr(),
			Objects:  []string{"AS-BFS"},
			MaxDepth: 1,
			MaxASNs:  2,
		}); !errors.Is(err, expander.ErrTooManyASNs) {
			t.Fatalf("BFS MaxASNs err = %v, want ErrTooManyASNs", err)
		}
	})
}

func TestRouteSetsMixedAFAndValidateASNs(t *testing.T) {

	t.Parallel()

	srv, eng := newTestPoolServer(t)
	srv.SetFixture("", "!iRS-MIXED,1",
		"192.0.2.0/24",
		"198.51.100.0/24^25-25",
		"2001:db8::/32",
		"2001:db8:2::/48^49",
		"not-a-prefix",
		"not-a-range^24",
		"192.0.2.0/24^bad",
	)
	srv.SetFixture("", "!iAS20597:RS-ROUTES,1", "203.0.113.0/24")
	srv.SetFixture("", "!iRS-EMPTY")
	srv.SetFixture("", "!iRS-BOMB,1", "10.0.0.0/8^24-24")

	srv.SetFixture("", "!gas100", "192.0.2.0/24")
	srv.SetFixture("", "!6as100") // returns 'C' (empty)
	srv.SetFixture("", "!6as200", "2001:db8::/32")
	// AS300 has neither v4 nor v6 (returns 'D').

	t.Run("route_sets_mixed_af", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:           srv.Addr(),
			Objects:        []string{"RS-MIXED", "rs-mixed", "AS20597:RS-ROUTES", "RS-MISSING"},
			IncludeV4:      true,
			IncludeV6:      true,
			ExpandPrefixes: true,
			Sequential:     true,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		wantV4 := []string{
			"192.0.2.0/24",
			"198.51.100.0/25",
			"198.51.100.128/25",
			"203.0.113.0/24",
		}

		if got := collectPrefixes(t, res.V4); !slices.Equal(got, wantV4) {
			t.Fatalf("V4 = %v, want %v", got, wantV4)
		}

		wantV6 := []string{
			"2001:db8::/32",
			"2001:db8:2::/49",
			"2001:db8:2:8000::/49",
		}

		if got := collectPrefixes(t, res.V6); !slices.Equal(got, wantV6) {
			t.Fatalf("V6 = %v, want %v", got, wantV6)
		}
	})

	t.Run("route_set_range_bomb_fails_fast", func(t *testing.T) {
		t.Parallel()

		_, err := eng.Expand(context.Background(), &expander.Query{
			Addr:                     srv.Addr(),
			Objects:                  []string{"RS-BOMB"},
			ExpandPrefixes:           true,
			MaxExpandedRangePrefixes: 64,
		})

		if !errors.Is(err, radix.ErrRangeTooLarge) {
			t.Fatalf("err = %v, want ErrRangeTooLarge", err)
		}
	})

	t.Run("route_set_ignored_when_expand_prefixes_false", func(t *testing.T) {
		t.Parallel()

		res, err := eng.Expand(context.Background(), &expander.Query{
			Addr:           srv.Addr(),
			Objects:        []string{"RS-MIXED"},
			ExpandPrefixes: false,
		})

		if err != nil {
			t.Fatalf("Expand failed: %v", err)
		}

		if res.IRRdQueries != 0 {
			t.Fatalf("expected 0 queries when ExpandPrefixes=false, got %d", res.IRRdQueries)
		}
	})

	t.Run("validate_asns_ipv4_ipv6_and_mixed", func(t *testing.T) {
		t.Parallel()

		resV4, err := eng.Expand(context.Background(), &expander.Query{
			Addr:         srv.Addr(),
			Objects:      []string{"AS100", "AS200", "AS300"},
			IncludeV4:    true,
			ValidateASNs: true,
		})

		if err != nil {
			t.Fatalf("v4 validate failed: %v", err)
		}

		if got := collectASNs(t, resV4.ASNs); !slices.Equal(got, []asn.ASN{100}) {
			t.Fatalf("v4 validated ASNs = %v, want [100]", got)
		}

		if resV4.PrunedASNs != 2 || resV4.V4.Len() != 0 {
			t.Fatalf("v4 PrunedASNs=%d V4.Len=%d, want 2 and 0", resV4.PrunedASNs, resV4.V4.Len())
		}

		resV6, err := eng.Expand(context.Background(), &expander.Query{
			Addr:         srv.Addr(),
			Objects:      []string{"AS100", "AS200", "AS300"},
			IncludeV6:    true,
			ValidateASNs: true,
		})

		if err != nil {
			t.Fatalf("v6 validate failed: %v", err)
		}

		if got := collectASNs(t, resV6.ASNs); !slices.Equal(got, []asn.ASN{200}) {
			t.Fatalf("v6 validated ASNs = %v, want [200]", got)
		}

		resMixed, err := eng.Expand(context.Background(), &expander.Query{
			Addr:           srv.Addr(),
			Objects:        []string{"AS100", "AS200", "AS300"},
			IncludeV4:      true,
			IncludeV6:      true,
			ExpandPrefixes: true,
			ValidateASNs:   true,
		})

		if err != nil {
			t.Fatalf("mixed validate failed: %v", err)
		}

		if got := collectASNs(t, resMixed.ASNs); !slices.Equal(got, []asn.ASN{100, 200}) {
			t.Fatalf("mixed validated ASNs = %v, want [100 200]", got)
		}

		if resMixed.V4.Len() != 1 || resMixed.V6.Len() != 1 {
			t.Fatalf("expected 1 v4 and 1 v6 prefix, got %d and %d", resMixed.V4.Len(), resMixed.V6.Len())
		}
	})
}

func TestProtocolErrorsAndFaults(t *testing.T) {

	t.Parallel()

	t.Run("irrd_F_and_E_errors_propagate", func(t *testing.T) {
		t.Parallel()

		srv, eng := newTestPoolServer(t)
		srv.SetFaults(irrdtest.FaultConfig{
			ErrorReplies: map[string]string{
				"!iAS-ERR,1": "F database unavailable",
				"!iAS-BFS":   "E multiple keys",
				"!iRS-ERR,1": "F invalid rset",
				"!gas100":    "F internal error",
			},
		})

		cases := []struct {
			name string
			q    *expander.Query
			code byte
		}{
			{
				name: "fast_asset",
				q:    &expander.Query{Addr: srv.Addr(), Objects: []string{"AS-ERR"}},
				code: 'F',
			},
			{
				name: "bfs_asset",
				q:    &expander.Query{Addr: srv.Addr(), Objects: []string{"AS-BFS"}, MaxDepth: 1},
				code: 'E',
			},
			{
				name: "rset",
				q:    &expander.Query{Addr: srv.Addr(), Objects: []string{"RS-ERR"}, ExpandPrefixes: true},
				code: 'F',
			},
			{
				name: "asn_routes",
				q:    &expander.Query{Addr: srv.Addr(), Objects: []string{"AS100"}, ExpandPrefixes: true},
				code: 'F',
			},
		}

		for _, tc := range cases {
			_, err := eng.Expand(context.Background(), tc.q)
			var protoErr *irrd.ProtocolError
			if !errors.As(err, &protoErr) || protoErr.Code != tc.code {
				t.Errorf("%s: err = %v, want *irrd.ProtocolError code %q", tc.name, err, tc.code)
			}
		}
	})

	t.Run("response_count_mismatch_and_control_token", func(t *testing.T) {
		t.Parallel()

		badCount := irrd.QuerierFunc(func(context.Context, *irrd.BatchRequest) ([]irrd.Response, error) {
			return nil, nil // mismatch: 1 cmd, 0 resps
		})

		eng := expander.NewEngine(badCount)
		_, err := eng.Expand(context.Background(), &expander.Query{
			Objects: []string{"AS-ONE"},
		})

		if !errors.Is(err, irrd.ErrMalformedReply) {
			t.Fatalf("mismatch err = %v, want ErrMalformedReply", err)
		}

		// Control character token in BFS reply is silently skipped.
		ctrlQuerier := irrd.QuerierFunc(func(context.Context, *irrd.BatchRequest) ([]irrd.Response, error) {
			return []irrd.Response{
				{Code: 'A', Tokens: []string{"AS-EVIL\x00", "AS100"}},
			}, nil
		})

		engCtrl := expander.NewEngine(ctrlQuerier)
		res, err := engCtrl.Expand(context.Background(), &expander.Query{
			Objects:  []string{"AS-ROOT"},
			MaxDepth: 2,
		})

		if err != nil {
			t.Fatalf("control token test failed: %v", err)
		}

		if got := collectASNs(t, res.ASNs); !slices.Equal(got, []asn.ASN{100}) {
			t.Fatalf("ASNs = %v, want [100]", got)
		}
	})

	t.Run("asn_route_range_bomb_fails_fast", func(t *testing.T) {
		t.Parallel()

		bombQuerier := irrd.QuerierFunc(func(context.Context, *irrd.BatchRequest) ([]irrd.Response, error) {
			return []irrd.Response{
				{Code: 'A', Tokens: []string{"10.0.0.0/8^24-24"}},
			}, nil
		})

		eng := expander.NewEngine(bombQuerier)
		_, err := eng.Expand(context.Background(), &expander.Query{
			Objects:                  []string{"AS100"},
			ExpandPrefixes:           true,
			MaxExpandedRangePrefixes: 16,
		})

		if !errors.Is(err, radix.ErrRangeTooLarge) {
			t.Fatalf("err = %v, want ErrRangeTooLarge", err)
		}
	})

	t.Run("context_canceled", func(t *testing.T) {
		t.Parallel()

		srv, eng := newTestPoolServer(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := eng.Expand(ctx, &expander.Query{
			Addr:    srv.Addr(),
			Objects: []string{"AS-ELTEL"},
		})

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

func TestEngineConcurrentStateless(t *testing.T) {

	t.Parallel()

	srv, eng := newTestPoolServer(t)
	srv.SetFixture("", "!iAS-A,1", "AS100")
	srv.SetFixture("", "!iAS-B,1", "AS200")
	srv.SetFixture("", "!gas100", "192.0.2.0/24")
	srv.SetFixture("", "!gas200", "198.51.100.0/24")

	const workers = 24
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()

			obj := "AS-A"
			wantPrefix := netip.MustParsePrefix("192.0.2.0/24")
			if id%2 == 1 {
				obj = "AS-B"
				wantPrefix = netip.MustParsePrefix("198.51.100.0/24")
			}

			res, err := eng.Expand(context.Background(), &expander.Query{
				Addr:           srv.Addr(),
				Objects:        []string{obj},
				ExpandPrefixes: true,
			})

			if err != nil {
				errs <- err
				return
			}

			if _, ok := res.V4.LookupExact(wantPrefix); !ok || res.V4.Len() != 1 {
				errs <- errors.New("unexpected concurrent expansion result")
			}
		}(i)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent Expand error: %v", err)
	}
}
