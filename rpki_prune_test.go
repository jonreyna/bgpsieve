package bgpsieve_test

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expand"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
	"github.com/jonreyna/bgpsieve/radix"
	"github.com/jonreyna/bgpsieve/rpki"
)

func mustTestPrefix(t *testing.T, raw string) netip.Prefix {

	t.Helper()

	p, err := netip.ParsePrefix(raw)
	if err != nil {
		t.Fatalf("parse prefix %q: %v", raw, err)
	}

	return p
}

func mustTestVRPTable(vrps []rpki.VRP) *rpki.Table {
	return rpki.NewTable(vrps, nil)
}

func collectTreeEntries(tree *radix.Tree) []radix.Entry {

	if tree == nil {
		return nil
	}

	var out []radix.Entry
	for e := range tree.Entries() {
		out = append(out, e)
	}

	return out
}

func TestTransformRPKIPruning(t *testing.T) {

	t.Parallel()

	t.Run("multi_origin_valid_invalid_notfound_and_as0", func(t *testing.T) {

		t.Parallel()

		ipv4 := radix.IPv4Tree()
		origins := expand.NewOriginIndex()

		// 192.0.2.0/24: AS100 (Valid) + AS200 (Invalid) -> stays, only AS100 remains in Result.Origins.
		pMulti := mustTestPrefix(t, "192.0.2.0/24")
		ipv4.Insert(pMulti)
		origins.AddOrigin(pMulti, 100, expand.OriginSourceIRR)
		origins.AddOrigin(pMulti, 200, expand.OriginSourceIRR)

		// 198.51.100.0/24: AS200 (Invalid wrong ASN) -> dropped.
		pInvalidASN := mustTestPrefix(t, "198.51.100.0/24")
		ipv4.Insert(pInvalidASN)
		origins.AddOrigin(pInvalidASN, 200, expand.OriginSourceIRR)

		// 198.51.101.0/25: AS300 (Invalid maxLength exceeded, VRP is /24 maxLen 24) -> dropped.
		pInvalidLen := mustTestPrefix(t, "198.51.101.0/25")
		ipv4.Insert(pInvalidLen)
		origins.AddOrigin(pInvalidLen, 300, expand.OriginSourceIRR)

		// 203.0.113.0/24: AS400 (NotFound, no covering VRP) -> stays.
		pNotFound := mustTestPrefix(t, "203.0.113.0/24")
		ipv4.Insert(pNotFound)
		origins.AddOrigin(pNotFound, 400, expand.OriginSourceIRR)

		// 198.18.0.0/24: AS500 covered by AS0 VRP -> dropped.
		pAS0 := mustTestPrefix(t, "198.18.0.0/24")
		ipv4.Insert(pAS0)
		origins.AddOrigin(pAS0, 500, expand.OriginSourceIRR)

		ipv6 := radix.IPv6Tree()
		p6Valid := mustTestPrefix(t, "2001:db8:1::/48")
		p6Invalid := mustTestPrefix(t, "2001:db8:2::/48")
		ipv6.Insert(p6Valid)
		ipv6.Insert(p6Invalid)
		origins.AddOrigin(p6Valid, 100, expand.OriginSourceIRR)
		origins.AddOrigin(p6Invalid, 999, expand.OriginSourceIRR)

		tbl := mustTestVRPTable([]rpki.VRP{
			{Prefix: pMulti, MaxLength: 24, ASN: 100},
			{Prefix: pInvalidASN, MaxLength: 24, ASN: 100},
			{Prefix: mustTestPrefix(t, "198.51.101.0/24"), MaxLength: 24, ASN: 300},
			{Prefix: mustTestPrefix(t, "198.18.0.0/16"), MaxLength: 24, ASN: 0},
			{Prefix: p6Valid, MaxLength: 48, ASN: 100},
			{Prefix: p6Invalid, MaxLength: 48, ASN: 100},
		})

		raw := &bgpsieve.RawResult{V4: ipv4, V6: ipv6, Origins: origins}
		res, err := bgpsieve.DefaultTransformer().Transform(context.Background(), raw, &bgpsieve.TransformOptions{
			RPKITable:       tbl,
			RPKIDropInvalid: true,
		})
		if err != nil {
			t.Fatalf("transform: %v", err)
		}

		gotV4 := collectTreeEntries(res.V4)
		if len(gotV4) != 2 || gotV4[0].Prefix != pMulti || gotV4[1].Prefix != pNotFound {
			t.Fatalf("v4 entries = %+v, want [%s %s]", gotV4, pMulti, pNotFound)
		}

		gotV6 := collectTreeEntries(res.V6)
		if len(gotV6) != 1 || gotV6[0].Prefix != p6Valid {
			t.Fatalf("v6 entries = %+v, want [%s]", gotV6, p6Valid)
		}

		// Multi-origin prefix retains only the non-invalid origin (AS100).
		info, ok := res.Origins.Lookup(pMulti)
		if !ok || !slices.Equal(info.ASNs, []asn.ASN{100}) {
			t.Fatalf("origins[%s] = %+v (ok=%v), want [100]", pMulti, info, ok)
		}

		if _, ok := res.Origins.Lookup(pInvalidASN); ok {
			t.Fatalf("dropped prefix %s still present in Result.Origins", pInvalidASN)
		}

		if res.Stats.RPKIValid != 2 || res.Stats.RPKINotFound != 1 || res.Stats.RPKIDroppedInvalid != 4 {
			t.Fatalf("RPKI stats = (valid=%d notfound=%d dropped=%d), want (2, 1, 4)",
				res.Stats.RPKIValid, res.Stats.RPKINotFound, res.Stats.RPKIDroppedInvalid)
		}
	})

	t.Run("pruning_runs_after_bogons_and_before_refine_and_aggregate", func(t *testing.T) {

		t.Parallel()

		v4Tree := radix.IPv4Tree()
		origins := expand.NewOriginIndex()

		// Bogon 10.0.0.0/24 must be stripped by bogon pass before RPKI stats are counted.
		pBogon := mustTestPrefix(t, "10.0.0.0/24")
		// Valid /24 and Invalid sibling /24 (non-bogon) that would aggregate to /23 if not pruned first.
		pValid := mustTestPrefix(t, "1.1.0.0/24")
		pInvalidSibling := mustTestPrefix(t, "1.1.1.0/24")
		// Invalid /16 (non-bogon) that would expand via -R 24 if refine ran before pruning.
		pInvalidSuper := mustTestPrefix(t, "8.8.0.0/16")

		for _, p := range []netip.Prefix{pBogon, pValid, pInvalidSibling, pInvalidSuper} {
			v4Tree.Insert(p)
		}

		origins.AddOrigin(pBogon, 999, expand.OriginSourceIRR)
		origins.AddOrigin(pValid, 100, expand.OriginSourceIRR)
		origins.AddOrigin(pInvalidSibling, 999, expand.OriginSourceIRR)
		origins.AddOrigin(pInvalidSuper, 999, expand.OriginSourceIRR)

		tbl := mustTestVRPTable([]rpki.VRP{
			{Prefix: pValid, MaxLength: 24, ASN: 100},
			{Prefix: pInvalidSibling, MaxLength: 24, ASN: 100},
			{Prefix: pInvalidSuper, MaxLength: 24, ASN: 100},
		})

		raw := &bgpsieve.RawResult{V4: v4Tree, Origins: origins}
		res, err := bgpsieve.DefaultTransformer().Transform(context.Background(), raw, &bgpsieve.TransformOptions{
			StripBogons:     true,
			RPKITable:       tbl,
			RPKIDropInvalid: true,
			RefineHigh:      24,
			Aggregate:       true,
		})
		if err != nil {
			t.Fatalf("transform: %v", err)
		}

		got := collectTreeEntries(res.V4)
		if len(got) != 1 || got[0].Prefix != pValid || got[0].IsAggregate {
			t.Fatalf("v4 entries = %+v, want single exact entry %s", got, pValid)
		}

		if res.Stats.BogonsStripped != 1 {
			t.Fatalf("BogonsStripped = %d, want 1", res.Stats.BogonsStripped)
		}

		// Bogon was stripped before RPKI, so only pValid (Valid) and 2 Invalid prefixes were evaluated.
		if res.Stats.RPKIValid != 1 || res.Stats.RPKIDroppedInvalid != 2 {
			t.Fatalf("RPKI stats = (valid=%d dropped=%d), want (1, 2)",
				res.Stats.RPKIValid, res.Stats.RPKIDroppedInvalid)
		}
	})

	t.Run("unknown_origin_keep_and_drop", func(t *testing.T) {

		t.Parallel()

		pStatic := mustTestPrefix(t, "198.51.100.0/24")
		pValid := mustTestPrefix(t, "192.0.2.0/24")

		tbl := mustTestVRPTable([]rpki.VRP{
			{Prefix: pStatic, MaxLength: 24, ASN: 100},
			{Prefix: pValid, MaxLength: 24, ASN: 100},
		})

		makeRaw := func() *bgpsieve.RawResult {

			ipv4Tree := radix.IPv4Tree()
			origins := expand.NewOriginIndex()
			ipv4Tree.Insert(pStatic)
			ipv4Tree.Insert(pValid)
			origins.MarkUnknown(pStatic, expand.OriginSourceStatic)
			origins.AddOrigin(pValid, 100, expand.OriginSourceIRR)
			return &bgpsieve.RawResult{V4: ipv4Tree, Origins: origins}
		}

		// Default/keep keeps unknown-origin prefix.
		resKeep, err := bgpsieve.DefaultTransformer().Transform(context.Background(), makeRaw(), &bgpsieve.TransformOptions{
			RPKITable:           tbl,
			RPKIDropInvalid:     true,
			UnknownOriginPolicy: bgpsieve.UnknownOriginKeep,
		})
		if err != nil {
			t.Fatalf("transform keep: %v", err)
		}

		if got := collectTreeEntries(resKeep.V4); len(got) != 2 {
			t.Fatalf("keep entries = %+v, want 2", got)
		}

		// Drop removes unknown-origin prefix.
		resDrop, err := bgpsieve.DefaultTransformer().Transform(context.Background(), makeRaw(), &bgpsieve.TransformOptions{
			RPKITable:           tbl,
			RPKIDropInvalid:     true,
			UnknownOriginPolicy: bgpsieve.UnknownOriginDrop,
		})
		if err != nil {
			t.Fatalf("transform drop: %v", err)
		}

		gotDrop := collectTreeEntries(resDrop.V4)
		if len(gotDrop) != 1 || gotDrop[0].Prefix != pValid {
			t.Fatalf("drop entries = %+v, want [%s]", gotDrop, pValid)
		}

		if resDrop.Stats.RPKIDroppedInvalid != 1 {
			t.Fatalf("drop RPKIDroppedInvalid = %d, want 1", resDrop.Stats.RPKIDroppedInvalid)
		}
	})

	t.Run("unknown_origin_lookup_resolves_routeset_via_irrd", func(t *testing.T) {

		t.Parallel()

		srv, err := irrdtest.NewServer()
		if err != nil {
			t.Fatalf("start mock irrd: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		srv.SetFixture("", "!iRS-TEST,1", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
		srv.SetFixture("", "!r192.0.2.0/24,o", "AS100")
		srv.SetFixture("", "!r198.51.100.0/24,o", "AS200")
		srv.SetFixture("", "!r203.0.113.0/24,o", "AS300")

		tbl := mustTestVRPTable([]rpki.VRP{
			{Prefix: mustTestPrefix(t, "192.0.2.0/24"), MaxLength: 24, ASN: 100},    // Valid
			{Prefix: mustTestPrefix(t, "198.51.100.0/24"), MaxLength: 24, ASN: 100}, // Invalid for AS200
		})

		pool := irrd.NewPool(&irrd.PoolConfig{MaxIdlePerKey: 1, MaxTotalConns: 2})
		t.Cleanup(func() { _ = pool.Close() })

		reg := format.DefaultRegistry()
		gen := bgpsieve.NewGenerator(bgpsieve.NewExpander(pool), bgpsieve.DefaultTransformer(), bgpsieve.NewRenderer(reg), reg)

		var out bytes.Buffer
		res, err := gen.Generate(context.Background(), &bgpsieve.Request{
			Addr:                srv.Addr(),
			Objects:             []string{"RS-TEST"},
			AddressFamily:       bgpsieve.IPv4,
			Vendor:              bgpsieve.VendorCisco,
			Name:                "NN",
			RPKITable:           tbl,
			RPKIDropInvalid:     true,
			UnknownOriginPolicy: bgpsieve.UnknownOriginLookup,
		}, &out)
		if err != nil {
			t.Fatalf("generate: %v", err)
		}

		rendered := out.String()
		if !strings.Contains(rendered, "192.0.2.0/24") || !strings.Contains(rendered, "203.0.113.0/24") {
			t.Fatalf("expected Valid and NotFound prefixes in output:\n%s", rendered)
		}

		if strings.Contains(rendered, "198.51.100.0/24") {
			t.Fatalf("expected Invalid route-set prefix 198.51.100.0/24 to be dropped:\n%s", rendered)
		}

		if res.Stats.RPKIValid != 1 || res.Stats.RPKINotFound != 1 || res.Stats.RPKIDroppedInvalid != 1 {
			t.Fatalf("stats = (valid=%d notfound=%d dropped=%d), want (1, 1, 1)",
				res.Stats.RPKIValid, res.Stats.RPKINotFound, res.Stats.RPKIDroppedInvalid)
		}
	})

	t.Run("nil_origins_fail_instead_of_keeping_everything", func(t *testing.T) {

		t.Parallel()

		v4 := radix.IPv4Tree()
		v4.Insert(mustTestPrefix(t, "198.51.100.0/24"))
		_, err := bgpsieve.DefaultTransformer().Transform(context.Background(), &bgpsieve.RawResult{V4: v4}, &bgpsieve.TransformOptions{
			RPKITable:       mustTestVRPTable([]rpki.VRP{{Prefix: mustTestPrefix(t, "198.51.100.0/24"), ASN: 100}}),
			RPKIDropInvalid: true,
		})
		if !errors.Is(err, bgpsieve.ErrMissingOrigins) {
			t.Fatalf("Transform error = %v, want ErrMissingOrigins", err)
		}
	})

	t.Run("validation_rejects_missing_table_or_invalid_policy", func(t *testing.T) {

		t.Parallel()

		reg := format.DefaultRegistry()
		req := &bgpsieve.Request{
			Objects:         []string{"AS100"},
			RPKIDropInvalid: true,
		}
		if err := req.Validate(reg); err == nil {
			t.Fatal("expected validation error when RPKIDropInvalid is true with nil RPKITable")
		}

		req2 := &bgpsieve.Request{
			Objects:             []string{"AS100"},
			UnknownOriginPolicy: bgpsieve.UnknownOriginPolicy("bogus"),
		}
		if err := req2.Validate(reg); err == nil {
			t.Fatal("expected validation error for unknown UnknownOriginPolicy")
		}
	})
}

func TestPropertyRPKIPruningSubsetAndDeterminism(t *testing.T) {

	t.Parallel()

	rng := rand.New(rand.NewPCG(20261206, 42))

	for trial := range 60 {
		ipv4 := radix.IPv4Tree()
		origins := expand.NewOriginIndex()

		prefixCount := 5 + rng.IntN(25)
		for range prefixCount {
			a := byte(192 + rng.IntN(16))
			b := byte(rng.IntN(256))
			c := byte(rng.IntN(256))
			plen := 16 + rng.IntN(9)
			prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{a, b, c, 0}), plen).Masked()
			ipv4.Insert(prefix)

			originCount := 1 + rng.IntN(3)
			for range originCount {
				originASN := asn.ASN(100 + rng.Uint32N(10))
				origins.AddOrigin(prefix, originASN, expand.OriginSourceIRR)
			}
		}

		vrpCount := 3 + rng.IntN(20)
		vrps := make([]rpki.VRP, 0, vrpCount)
		for range vrpCount {
			first := byte(192 + rng.IntN(16))
			data := byte(rng.IntN(256))
			plen := 16 + rng.IntN(8)
			maxLen := uint8(plen + rng.IntN(25-plen))
			var vrpASN asn.ASN
			if rng.IntN(5) != 0 {
				vrpASN = 100 + asn.ASN(rng.Uint32N(10))
			}

			vrps = append(vrps, rpki.VRP{
				Prefix:    netip.PrefixFrom(netip.AddrFrom4([4]byte{first, data, 0, 0}), plen).Masked(),
				MaxLength: maxLen,
				ASN:       vrpASN,
			})
		}

		tblA := mustTestVRPTable(vrps)

		shuffled := slices.Clone(vrps)
		rng.Shuffle(len(shuffled), func(i, j int) {
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		})

		tblB := mustTestVRPTable(shuffled)

		raw := &bgpsieve.RawResult{V4: ipv4, Origins: origins}
		unpruned, err := bgpsieve.DefaultTransformer().Transform(context.Background(), raw, &bgpsieve.TransformOptions{})
		if err != nil {
			t.Fatalf("trial %d unpruned: %v", trial, err)
		}

		prunedA, err := bgpsieve.DefaultTransformer().Transform(context.Background(), raw, &bgpsieve.TransformOptions{
			RPKITable:       tblA,
			RPKIDropInvalid: true,
		})
		if err != nil {
			t.Fatalf("trial %d prunedA: %v", trial, err)
		}

		prunedB, err := bgpsieve.DefaultTransformer().Transform(context.Background(), raw, &bgpsieve.TransformOptions{
			RPKITable:       tblB,
			RPKIDropInvalid: true,
		})
		if err != nil {
			t.Fatalf("trial %d prunedB: %v", trial, err)
		}

		unprunedSet := make(map[netip.Prefix]struct{})
		for _, e := range collectTreeEntries(unpruned.V4) {
			unprunedSet[e.Prefix] = struct{}{}
		}

		entriesA := collectTreeEntries(prunedA.V4)
		entriesB := collectTreeEntries(prunedB.V4)

		if !slices.Equal(entriesA, entriesB) {
			t.Fatalf("trial %d non-deterministic across VRP ordering: A=%v B=%v", trial, entriesA, entriesB)
		}

		for _, entry := range entriesA {
			if _, ok := unprunedSet[entry.Prefix]; !ok {
				t.Fatalf("trial %d pruned output prefix %s not in unpruned input", trial, entry.Prefix)
			}

			info, ok := prunedA.Origins.Lookup(entry.Prefix)
			if !ok || len(info.ASNs) == 0 {
				t.Fatalf("trial %d surviving prefix %s missing origins", trial, entry.Prefix)
			}

			for _, originASN := range info.ASNs {
				if tblA.Validate(entry.Prefix, originASN) == rpki.Invalid {
					t.Fatalf("trial %d surviving prefix %s retained Invalid origin AS%d", trial, entry.Prefix, originASN)
				}
			}
		}
	}
}

// TestTransformRPKICapsRefinement checks that -R and -r never extend an entry
// past the lengths RPKI allows once pruning is on, since a prefix-list range
// would otherwise admit more-specifics that validation marks Invalid.
func TestTransformRPKICapsRefinement(t *testing.T) {

	t.Parallel()

	type route struct {
		prefix string
		origin asn.ASN // 0 means the origin is unknown, as for a static prefix.
	}

	newVRP := func(prefix string, maxLength uint8, originASN asn.ASN) rpki.VRP {
		return rpki.VRP{Prefix: netip.MustParsePrefix(prefix), MaxLength: maxLength, ASN: originASN}
	}

	newRange := func(prefix string, low, hi uint8) radix.Entry {
		return radix.Entry{Prefix: netip.MustParsePrefix(prefix), IsAggregate: true, AggregateLow: low, AggregateHi: hi}
	}

	exact := func(prefix string) radix.Entry { return radix.Entry{Prefix: netip.MustParsePrefix(prefix)} }

	cases := []struct {
		name        string
		routes      []route
		vrps        []rpki.VRP
		refineLow   uint8
		refineHigh  uint8
		noDrop      bool
		wantEntries []radix.Entry
	}{
		{
			name:        "stops_at_vrp_max_length",
			routes:      []route{{"198.51.100.0/22", 100}},
			vrps:        []rpki.VRP{newVRP("198.51.100.0/22", 22, 100)},
			refineHigh:  24,
			wantEntries: []radix.Entry{exact("198.51.100.0/22")},
		},
		{
			name:        "refines_up_to_vrp_max_length",
			routes:      []route{{"198.51.100.0/22", 100}},
			vrps:        []rpki.VRP{newVRP("198.51.100.0/22", 23, 100)},
			refineHigh:  24,
			wantEntries: []radix.Entry{newRange("198.51.100.0/22", 22, 23)},
		},
		{
			name:        "refines_fully_when_vrp_allows",
			routes:      []route{{"198.51.100.0/22", 100}},
			vrps:        []rpki.VRP{newVRP("198.51.100.0/22", 24, 100)},
			refineHigh:  24,
			wantEntries: []radix.Entry{newRange("198.51.100.0/22", 22, 24)},
		},
		{
			name:   "largest_matching_max_length_wins",
			routes: []route{{"198.51.100.0/22", 100}},
			vrps: []rpki.VRP{
				newVRP("198.51.100.0/22", 22, 100),
				newVRP("198.51.96.0/20", 24, 100),
			},
			refineHigh:  24,
			wantEntries: []radix.Entry{newRange("198.51.100.0/22", 22, 24)},
		},
		{
			name:   "other_origins_max_length_ignored",
			routes: []route{{"198.51.100.0/22", 100}},
			vrps: []rpki.VRP{
				newVRP("198.51.100.0/22", 22, 100),
				newVRP("198.51.100.0/22", 24, 200),
			},
			refineHigh:  24,
			wantEntries: []radix.Entry{exact("198.51.100.0/22")},
		},
		{
			name:        "not_found_stops_before_inner_vrp",
			routes:      []route{{"198.51.100.0/22", 100}},
			vrps:        []rpki.VRP{newVRP("198.51.101.0/24", 24, 999)},
			refineHigh:  24,
			wantEntries: []radix.Entry{newRange("198.51.100.0/22", 22, 23)},
		},
		{
			name:        "not_found_without_inner_vrp_refines_fully",
			routes:      []route{{"198.51.100.0/22", 100}},
			vrps:        []rpki.VRP{newVRP("203.0.113.0/24", 24, 999)},
			refineHigh:  24,
			wantEntries: []radix.Entry{newRange("198.51.100.0/22", 22, 24)},
		},
		{
			name:        "unknown_origin_under_vrp_stays_exact",
			routes:      []route{{"198.51.100.0/22", 0}},
			vrps:        []rpki.VRP{newVRP("198.51.100.0/22", 24, 100)},
			refineHigh:  24,
			wantEntries: []radix.Entry{exact("198.51.100.0/22")},
		},
		{
			name: "more_specific_keeps_its_own_range",
			routes: []route{
				{"198.51.0.0/16", 100},
				{"198.51.64.0/18", 100},
			},
			vrps: []rpki.VRP{
				newVRP("198.51.0.0/16", 20, 100),
				newVRP("198.51.64.0/18", 24, 100),
			},
			refineHigh: 24,
			wantEntries: []radix.Entry{
				newRange("198.51.0.0/16", 16, 20),
				newRange("198.51.64.0/18", 18, 24),
			},
		},
		{
			name:        "refine_low_capped",
			routes:      []route{{"198.51.100.0/22", 100}},
			vrps:        []rpki.VRP{newVRP("198.51.100.0/22", 23, 100)},
			refineLow:   23,
			wantEntries: []radix.Entry{newRange("198.51.100.0/22", 23, 23)},
		},
		{
			name:      "refine_low_above_cap_removes_entry",
			routes:    []route{{"198.51.100.0/22", 100}},
			vrps:      []rpki.VRP{newVRP("198.51.100.0/22", 23, 100)},
			refineLow: 24,
		},
		{
			name:        "ipv6_capped",
			routes:      []route{{"2001:db8::/32", 100}},
			vrps:        []rpki.VRP{newVRP("2001:db8::/32", 40, 100)},
			refineHigh:  48,
			wantEntries: []radix.Entry{newRange("2001:db8::/32", 32, 40)},
		},
		{
			name:        "without_drop_invalid_rpki_ignored",
			routes:      []route{{"198.51.100.0/22", 100}},
			vrps:        []rpki.VRP{newVRP("198.51.100.0/22", 22, 100)},
			refineHigh:  24,
			noDrop:      true,
			wantEntries: []radix.Entry{newRange("198.51.100.0/22", 22, 24)},
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			raw := &bgpsieve.RawResult{Origins: expand.NewOriginIndex()}
			for _, request := range test.routes {
				parsedPrefix := netip.MustParsePrefix(request.prefix)
				tree := &raw.V4
				if parsedPrefix.Addr().Is6() {
					tree = &raw.V6
				}

				if *tree == nil {
					*tree = radix.NewTree(parsedPrefix.Addr().Is6())
				}

				(*tree).Insert(parsedPrefix)
				if request.origin == 0 {
					raw.Origins.MarkUnknown(parsedPrefix, expand.OriginSourceStatic)
				} else {
					raw.Origins.AddOrigin(parsedPrefix, request.origin, expand.OriginSourceIRR)
				}
			}

			res, err := bgpsieve.DefaultTransformer().Transform(context.Background(), raw, &bgpsieve.TransformOptions{
				RPKITable:       mustTestVRPTable(test.vrps),
				RPKIDropInvalid: !test.noDrop,
				RefineLow:       test.refineLow,
				RefineHigh:      test.refineHigh,
			})
			if err != nil {
				t.Fatalf("Transform: %v", err)
			}

			got := append(collectTreeEntries(res.V4), collectTreeEntries(res.V6)...)
			if !slices.Equal(got, test.wantEntries) {
				t.Errorf("entries = %+v, want %+v", got, test.wantEntries)
			}
		})
	}
}

func TestPrunedSiblings(t *testing.T) {

	t.Parallel()

	for _, test := range []struct {
		name, parent, left, right string
		length                    uint8
		second                    asn.ASN
	}{
		{"same", "192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25", 25, 100},
		{"mixed", "192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25", 25, 101},
		{"v6", "2001:db8::/32", "2001:db8::/33", "2001:db8:8000::/33", 33, 100},
		{"mixed6", "2001:db8::/32", "2001:db8::/33", "2001:db8:8000::/33", 33, 101},
	} {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			parent, left, right := mustTestPrefix(t, test.parent), mustTestPrefix(t, test.left), mustTestPrefix(t, test.right)
			table := rpki.NewTable([]rpki.VRP{
				{Prefix: parent, MaxLength: test.length - 1, ASN: 200},
				{Prefix: left, MaxLength: test.length, ASN: 100},
				{Prefix: right, MaxLength: test.length, ASN: test.second},
			}, nil)
			raw := &bgpsieve.RawResult{Origins: expand.NewOriginIndex()}
			tree := radix.IPv4Tree()
			if parent.Addr().Is6() {
				tree = radix.IPv6Tree()
				raw.V6 = tree
			} else {
				raw.V4 = tree
			}

			tree.Insert(left)
			tree.Insert(right)
			raw.Origins.AddOrigin(left, 100, expand.OriginSourceIRR)
			raw.Origins.AddOrigin(right, test.second, expand.OriginSourceIRR)
			options := &bgpsieve.TransformOptions{RPKITable: table, RPKIDropInvalid: true, Aggregate: true}
			result, err := bgpsieve.DefaultTransformer().Transform(t.Context(), raw, options)
			if err != nil {
				t.Fatal(err)
			}

			entries := append(collectTreeEntries(result.V4), collectTreeEntries(result.V6)...)
			if len(entries) != 1 || entries[0].Prefix != parent || !entries[0].IsAggregate || entries[0].AggregateLow != test.length || entries[0].AggregateHi != test.length {
				t.Fatalf("ordinary aggregation widened or lost siblings: %+v", entries)
			}

			options.Aggregate = false
			options.HyperAggregate = true
			request := &bgpsieve.Request{Objects: []string{"AS100"}, HyperAggregate: true, RPKIDropInvalid: true, RPKITable: table}
			var invalid *bgpsieve.ErrorValidation
			if err := request.Validate(nil); !errors.As(err, &invalid) || invalid.Field != "hyperaggregate" {
				t.Errorf("Validate returned %v", err)
			}

			if result, err := bgpsieve.DefaultTransformer().Transform(t.Context(), raw, options); result != nil || !errors.As(err, &invalid) || invalid.Field != "hyperaggregate" {
				t.Errorf("hyper-aggregation returned %+v, %v", result, err)
			}
		})
	}
}

func TestRefinementNeedsDescendants(t *testing.T) {

	t.Parallel()
	parent := mustTestPrefix(t, "192.0.2.0/24")
	server, err := irrdtest.NewServer()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = server.Close() })
	if err = server.SetRouteObject("RPKI", "route: 192.0.2.0/25\norigin: AS200\nmax-length: 25\nsource: RPKI\n"); err != nil {
		t.Fatal(err)
	}

	pool := irrd.NewPool(nil)
	t.Cleanup(func() { _ = pool.Close() })
	partial, err := rpki.LoadFromIRRd(t.Context(), pool, rpki.IRRdOptions{
		Backend: "local", Addr: server.Addr(), Prefixes: []netip.Prefix{parent},
	})
	if err != nil || partial.Len() != 0 {
		t.Fatalf("expected no covering record, got %v, %v", partial, err)
	}

	full := rpki.NewTable([]rpki.VRP{{Prefix: mustTestPrefix(t, "192.0.2.0/25"), MaxLength: 25, ASN: 200}}, nil)
	for _, test := range []struct {
		name   string
		table  *rpki.Table
		high   uint8
		reject bool
	}{
		{"full", full, 26, false},
		{"covering", partial, 26, true},
		{"overrides", rpki.ApplySLURM(partial, &rpki.SLURM{}), 26, true},
		{"exact", partial, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			raw := &bgpsieve.RawResult{V4: radix.IPv4Tree(), Origins: expand.NewOriginIndex()}
			raw.V4.Insert(parent)
			raw.Origins.AddOrigin(parent, 101, expand.OriginSourceIRR)
			req := &bgpsieve.Request{Objects: []string{"AS101"}, RPKIDropInvalid: true, RPKITable: test.table, RefineHigh: test.high}
			if err := req.Validate(nil); (err != nil) != test.reject {
				t.Errorf("validation: %v", err)
			}

			result, err := bgpsieve.DefaultTransformer().Transform(t.Context(), raw, req.TransformOptions())
			if test.reject {
				if result != nil || err == nil {
					t.Fatalf("refined with incomplete data: %+v, %v", result, err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			entries := collectTreeEntries(result.V4)
			if len(entries) != 1 || entries[0].Prefix != parent || entries[0].IsAggregate {
				t.Fatalf("expected exact parent, got %+v", entries)
			}
		})
	}
}

func TestExplicitRefinementCeiling(t *testing.T) {

	t.Parallel()
	parent := mustTestPrefix(t, "192.0.2.0/24")
	child := mustTestPrefix(t, "192.0.2.0/25")
	for _, test := range []struct {
		name                    string
		compat                  bgpsieve.Compat
		prune                   bool
		low, high               uint8
		matchParent, matchChild bool
	}{
		{"equal", "", false, 24, 24, true, false},
		{"lower", "", false, 23, 24, true, false},
		{"higher", "", false, 24, 25, true, true},
		{"child only", "", false, 25, 25, false, true},
		{"validated", "", true, 24, 24, true, false},
		{"legacy", bgpsieve.CompatBgpq3, false, 24, 24, true, true},
		{"legacy4", bgpsieve.CompatBgpq4, false, 24, 24, true, true},
		{"validated legacy", bgpsieve.CompatBgpq4, true, 24, 24, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			raw := &bgpsieve.RawResult{V4: radix.IPv4Tree(), Origins: expand.NewOriginIndex()}
			raw.V4.Insert(parent)
			raw.Origins.AddOrigin(parent, 100, expand.OriginSourceIRR)
			req := &bgpsieve.Request{RefineLow: test.low, RefineHigh: test.high, Compat: test.compat, RPKIDropInvalid: test.prune, RPKITable: rpki.NewTable([]rpki.VRP{{Prefix: parent, MaxLength: 28, ASN: 100}}, nil)}
			result, err := bgpsieve.DefaultTransformer().Transform(t.Context(), raw, req.TransformOptions())
			if err != nil {
				t.Fatal(err)
			}

			entries := collectTreeEntries(result.V4)
			if len(entries) != 1 || entries[0].Matches(parent) != test.matchParent || entries[0].Matches(child) != test.matchChild {
				t.Errorf("unexpected refinement: %+v", entries)
			}
		})
	}
}
