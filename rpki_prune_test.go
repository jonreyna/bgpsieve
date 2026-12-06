package bgpsieve_test

import (
	"bytes"
	"context"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
	"github.com/jonreyna/bgpsieve/radix"
	"github.com/jonreyna/bgpsieve/rpki"
)

func mustTestPrefix(t *testing.T, s string) netip.Prefix {

	t.Helper()

	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("parse prefix %q: %v", s, err)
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

		v4 := radix.NewIPv4Tree()
		origins := expander.NewOriginIndex()

		// 192.0.2.0/24: AS100 (Valid) + AS200 (Invalid) -> stays, only AS100 remains in Result.Origins.
		pMulti := mustTestPrefix(t, "192.0.2.0/24")
		v4.Insert(pMulti)
		origins.AddOrigin(pMulti, 100, expander.OriginSourceIRR)
		origins.AddOrigin(pMulti, 200, expander.OriginSourceIRR)

		// 198.51.100.0/24: AS200 (Invalid wrong ASN) -> dropped.
		pInvalidASN := mustTestPrefix(t, "198.51.100.0/24")
		v4.Insert(pInvalidASN)
		origins.AddOrigin(pInvalidASN, 200, expander.OriginSourceIRR)

		// 198.51.101.0/25: AS300 (Invalid maxLength exceeded, VRP is /24 maxLen 24) -> dropped.
		pInvalidLen := mustTestPrefix(t, "198.51.101.0/25")
		v4.Insert(pInvalidLen)
		origins.AddOrigin(pInvalidLen, 300, expander.OriginSourceIRR)

		// 203.0.113.0/24: AS400 (NotFound, no covering VRP) -> stays.
		pNotFound := mustTestPrefix(t, "203.0.113.0/24")
		v4.Insert(pNotFound)
		origins.AddOrigin(pNotFound, 400, expander.OriginSourceIRR)

		// 198.18.0.0/24: AS500 covered by AS0 VRP -> dropped.
		pAS0 := mustTestPrefix(t, "198.18.0.0/24")
		v4.Insert(pAS0)
		origins.AddOrigin(pAS0, 500, expander.OriginSourceIRR)

		v6 := radix.NewIPv6Tree()
		p6Valid := mustTestPrefix(t, "2001:db8:1::/48")
		p6Invalid := mustTestPrefix(t, "2001:db8:2::/48")
		v6.Insert(p6Valid)
		v6.Insert(p6Invalid)
		origins.AddOrigin(p6Valid, 100, expander.OriginSourceIRR)
		origins.AddOrigin(p6Invalid, 999, expander.OriginSourceIRR)

		tbl := mustTestVRPTable([]rpki.VRP{
			{Prefix: pMulti, MaxLength: 24, ASN: 100},
			{Prefix: pInvalidASN, MaxLength: 24, ASN: 100},
			{Prefix: mustTestPrefix(t, "198.51.101.0/24"), MaxLength: 24, ASN: 300},
			{Prefix: mustTestPrefix(t, "198.18.0.0/16"), MaxLength: 24, ASN: 0},
			{Prefix: p6Valid, MaxLength: 48, ASN: 100},
			{Prefix: p6Invalid, MaxLength: 48, ASN: 100},
		})

		raw := &bgpsieve.RawResult{V4: v4, V6: v6, Origins: origins}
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

		v4 := radix.NewIPv4Tree()
		origins := expander.NewOriginIndex()

		// Bogon 10.0.0.0/24 must be stripped by bogon pass before RPKI stats are counted.
		pBogon := mustTestPrefix(t, "10.0.0.0/24")
		// Valid /24 and Invalid sibling /24 (non-bogon) that would aggregate to /23 if not pruned first.
		pValid := mustTestPrefix(t, "1.1.0.0/24")
		pInvalidSibling := mustTestPrefix(t, "1.1.1.0/24")
		// Invalid /16 (non-bogon) that would expand via -R 24 if refine ran before pruning.
		pInvalidSuper := mustTestPrefix(t, "8.8.0.0/16")

		for _, p := range []netip.Prefix{pBogon, pValid, pInvalidSibling, pInvalidSuper} {
			v4.Insert(p)
		}

		origins.AddOrigin(pBogon, 999, expander.OriginSourceIRR)
		origins.AddOrigin(pValid, 100, expander.OriginSourceIRR)
		origins.AddOrigin(pInvalidSibling, 999, expander.OriginSourceIRR)
		origins.AddOrigin(pInvalidSuper, 999, expander.OriginSourceIRR)

		tbl := mustTestVRPTable([]rpki.VRP{
			{Prefix: pValid, MaxLength: 24, ASN: 100},
			{Prefix: pInvalidSibling, MaxLength: 24, ASN: 100},
			{Prefix: pInvalidSuper, MaxLength: 24, ASN: 100},
		})

		raw := &bgpsieve.RawResult{V4: v4, Origins: origins}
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
			v4 := radix.NewIPv4Tree()
			origins := expander.NewOriginIndex()
			v4.Insert(pStatic)
			v4.Insert(pValid)
			origins.MarkUnknown(pStatic, expander.OriginSourceStatic)
			origins.AddOrigin(pValid, 100, expander.OriginSourceIRR)
			return &bgpsieve.RawResult{V4: v4, Origins: origins}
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
		v4 := radix.NewIPv4Tree()
		origins := expander.NewOriginIndex()

		prefixCount := 5 + rng.IntN(25)
		for range prefixCount {
			a := byte(192 + rng.IntN(16))
			b := byte(rng.IntN(256))
			c := byte(rng.IntN(256))
			plen := 16 + rng.IntN(9)
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{a, b, c, 0}), plen).Masked()
			v4.Insert(p)

			originCount := 1 + rng.IntN(3)
			for range originCount {
				originASN := asn.ASN(100 + rng.Uint32N(10))
				origins.AddOrigin(p, originASN, expander.OriginSourceIRR)
			}
		}

		vrpCount := 3 + rng.IntN(20)
		vrps := make([]rpki.VRP, 0, vrpCount)
		for range vrpCount {
			a := byte(192 + rng.IntN(16))
			b := byte(rng.IntN(256))
			plen := 16 + rng.IntN(8)
			maxLen := uint8(plen + rng.IntN(25-plen))
			var vrpASN uint32
			if rng.IntN(5) != 0 {
				vrpASN = 100 + rng.Uint32N(10)
			}

			vrps = append(vrps, rpki.VRP{
				Prefix:    netip.PrefixFrom(netip.AddrFrom4([4]byte{a, b, 0, 0}), plen).Masked(),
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

		raw := &bgpsieve.RawResult{V4: v4, Origins: origins}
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

		for _, e := range entriesA {
			if _, ok := unprunedSet[e.Prefix]; !ok {
				t.Fatalf("trial %d pruned output prefix %s not in unpruned input", trial, e.Prefix)
			}

			info, ok := prunedA.Origins.Lookup(e.Prefix)
			if !ok || len(info.ASNs) == 0 {
				t.Fatalf("trial %d surviving prefix %s missing origins", trial, e.Prefix)
			}

			for _, originASN := range info.ASNs {
				if tblA.Validate(e.Prefix, uint32(originASN)) == rpki.Invalid {
					t.Fatalf("trial %d surviving prefix %s retained Invalid origin AS%d", trial, e.Prefix, originASN)
				}
			}
		}
	}
}
