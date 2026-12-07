package radix

import (
	"net/netip"
	"slices"
	"testing"
)

func verifyAggregateEquivalence(t *testing.T, orig []netip.Prefix, agg *Tree) {

	t.Helper()
	entries := collectEntries(agg)
	origSet := make(map[netip.Prefix]struct{}, len(orig))
	for _, p := range orig {
		origSet[p.Masked()] = struct{}{}
	}

	matchesAny := func(q netip.Prefix) bool {

		for _, e := range entries {
			if e.Matches(q) {
				return true
			}
		}

		return false
	}

	// Every original prefix must match.
	for prefix := range origSet {
		if !matchesAny(prefix) {
			t.Fatalf("aggregated tree denied original prefix %s; entries=%v", prefix, entries)
		}

		// Check immediate parent and children (if not in origSet, must be denied).
		if prefix.Bits() > 0 {
			parent := netip.PrefixFrom(prefix.Addr(), prefix.Bits()-1).Masked()
			_, wantParent := origSet[parent]
			if got := matchesAny(parent); got != wantParent {
				t.Fatalf("parent probe %s: got=%v want=%v; entries=%v", parent, got, wantParent, entries)
			}
		}

		maxBits := prefix.Addr().BitLen()
		if prefix.Bits() < maxBits {
			left := netip.PrefixFrom(prefix.Addr(), prefix.Bits()+1)
			right := netip.PrefixFrom(setBit(prefix.Addr(), uint8(prefix.Bits()+1)), prefix.Bits()+1)
			for _, child := range []netip.Prefix{left, right} {
				_, wantChild := origSet[child]
				if got := matchesAny(child); got != wantChild {
					t.Fatalf("child probe %s: got=%v want=%v; entries=%v", child, got, wantChild, entries)
				}
			}
		}
	}
}

func TestAggregateAllFiveBranches(t *testing.T) {

	t.Parallel()

	// Nil & empty safety.
	var nilTree *Tree
	nilTree.Aggregate()
	nilTree.HyperAggregate()
	nilTree.Refine(24)
	nilTree.RefineLow(24)
	IPv4Tree().Aggregate()
	IPv4Tree().HyperAggregate()

	t.Run("branch1_exact_siblings_under_glue", func(t *testing.T) {

		t.Parallel()
		tree := IPv4Tree()
		input := []netip.Prefix{
			mustPrefix(t, "10.0.0.0/24"),
			mustPrefix(t, "10.0.1.0/24"),
		}

		for _, p := range input {
			tree.Insert(p)
		}

		tree.Aggregate()
		want := []Entry{{Prefix: mustPrefix(t, "10.0.0.0/23"), IsAggregate: true, AggregateLow: 24, AggregateHi: 24}}
		if got := collectEntries(tree); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}

		verifyAggregateEquivalence(t, input, tree)
	})

	t.Run("branch1_exact_siblings_under_active_parent", func(t *testing.T) {

		t.Parallel()
		transport := IPv4Tree()
		rawInput := []netip.Prefix{
			mustPrefix(t, "10.0.0.0/23"),
			mustPrefix(t, "10.0.0.0/24"),
			mustPrefix(t, "10.0.1.0/24"),
		}

		for _, p := range rawInput {
			transport.Insert(p)
		}

		transport.Aggregate()
		want := []Entry{{Prefix: mustPrefix(t, "10.0.0.0/23"), IsAggregate: true, AggregateLow: 23, AggregateHi: 24}}
		if got := collectEntries(transport); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}

		verifyAggregateEquivalence(t, rawInput, transport)
	})

	t.Run("branch1_exact_siblings_with_matching_sons", func(t *testing.T) {

		t.Parallel()
		// 10.0.0.0/24 + all 4 /26s under it (creates son [26,26] on /24)
		// 10.0.1.0/24 + all 4 /26s under it (creates son [26,26] on /24)
		// Under glue /23 -> merges exact /24s AND merges their matching sons!
		tracker := IPv4Tree()
		subs, err := ExpandRange("10.0.0.0/23^26", ParseOptions{}, 0, 100)
		if err != nil {
			t.Fatal(err)
		}

		input1 := make([]netip.Prefix, 0, 2+len(subs))
		input1 = append(input1, mustPrefix(t, "10.0.0.0/24"), mustPrefix(t, "10.0.1.0/24"))
		input1 = append(input1, subs...)
		for _, p := range input1 {
			tracker.Insert(p)
		}

		tracker.Aggregate()
		want := []Entry{
			{Prefix: mustPrefix(t, "10.0.0.0/23"), IsAggregate: true, AggregateLow: 24, AggregateHi: 24},
			{Prefix: mustPrefix(t, "10.0.0.0/23"), IsAggregate: true, AggregateLow: 26, AggregateHi: 26},
		}

		if got := collectEntries(tracker); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}

		verifyAggregateEquivalence(t, input1, tracker)

		// Verify Clone, early break inside son chain, and Delete handle son chains cleanly.
		cloned := tracker.Clone()
		if !slices.Equal(collectEntries(cloned), want) {
			t.Fatalf("Clone of tree with son mismatch: got %v, want %v", collectEntries(cloned), want)
		}

		sonBreak := 0
		for range cloned.Entries() {
			sonBreak++
			if sonBreak == 2 {
				break
			}
		}

		if sonBreak != 2 {
			t.Fatalf("early break on son chain yielded %d", sonBreak)
		}

		if !cloned.Delete(mustPrefix(t, "10.0.0.0/23")) {
			t.Fatal("Delete of node with son failed")
		}
	})

	t.Run("branch2a_2b_2c_and_son_son_chain", func(t *testing.T) {

		t.Parallel()
		// Branch 2a: 4 /24s under glue /22 -> 10.0.0.0/22 [24,24].
		tr2a := IPv4Tree()
		in2a, _ := ExpandRange("10.0.0.0/22^24", ParseOptions{}, 0, 100)
		for _, p := range in2a {
			tr2a.Insert(p)
		}

		tr2a.Aggregate()
		want2a := []Entry{{Prefix: mustPrefix(t, "10.0.0.0/22"), IsAggregate: true, AggregateLow: 24, AggregateHi: 24}}
		if got := collectEntries(tr2a); !slices.Equal(got, want2a) {
			t.Fatalf("2a got %v, want %v", got, want2a)
		}

		verifyAggregateEquivalence(t, in2a, tr2a)

		// Branch 2b: /22 + both /23s + all 4 /24s -> 10.0.0.0/22 [22,24].
		tr2b := IPv4Tree()
		in2b, _ := ExpandRange("10.0.0.0/22^22-24", ParseOptions{}, 0, 100)
		for _, p := range in2b {
			tr2b.Insert(p)
		}

		tr2b.Aggregate()
		want2b := []Entry{{Prefix: mustPrefix(t, "10.0.0.0/22"), IsAggregate: true, AggregateLow: 22, AggregateHi: 24}}
		if got := collectEntries(tr2b); !slices.Equal(got, want2b) {
			t.Fatalf("2b got %v, want %v", got, want2b)
		}

		verifyAggregateEquivalence(t, in2b, tr2b)

		// Branch 2c + son.son: active /22 + all 4 /24s + all 16 /26s (no /23s, no /25s).
		tr2c := IPv4Tree()
		p24, _ := ExpandRange("10.0.0.0/22^24", ParseOptions{}, 0, 100)
		p26, _ := ExpandRange("10.0.0.0/22^26", ParseOptions{}, 0, 100)
		in2c := make([]netip.Prefix, 0, 1+len(p24)+len(p26))
		in2c = append(in2c, mustPrefix(t, "10.0.0.0/22"))
		in2c = append(in2c, p24...)
		in2c = append(in2c, p26...)
		for _, p := range in2c {
			tr2c.Insert(p)
		}

		tr2c.Aggregate()
		want2c := []Entry{
			{Prefix: mustPrefix(t, "10.0.0.0/22"), IsAggregate: false},
			{Prefix: mustPrefix(t, "10.0.0.0/22"), IsAggregate: true, AggregateLow: 24, AggregateHi: 24},
			{Prefix: mustPrefix(t, "10.0.0.0/22"), IsAggregate: true, AggregateLow: 26, AggregateHi: 26},
		}

		if got := collectEntries(tr2c); !slices.Equal(got, want2c) {
			t.Fatalf("2c son.son got %v, want %v", got, want2c)
		}

		if tr2c.Len() != 3 {
			t.Fatalf("Len() with son.son = %d, want 3", tr2c.Len())
		}

		verifyAggregateEquivalence(t, in2c, tr2c)

		// Calling Aggregate again must be idempotent.
		tr2c.Aggregate()
		if got := collectEntries(tr2c); !slices.Equal(got, want2c) {
			t.Fatalf("idempotent Aggregate got %v, want %v", got, want2c)
		}
	})

	t.Run("branch3_and_branch4_asymmetric_son_merge", func(t *testing.T) {

		t.Parallel()
		// Branch 3 (l.son + r) under glue parent and active parent:
		// Left half 10.0.0.0/23 (active) + its 4 /25s (creates l.son [25,25]);
		// Right half 10.0.2.0/23 (glue) + its 4 /25s (r is aggregate [25,25]).
		for _, activeRoot := range []bool{false, true} {
			tr3 := IPv4Tree()
			var in3 []netip.Prefix
			if activeRoot {
				in3 = append(in3, mustPrefix(t, "10.0.0.0/22"))
			}

			in3 = append(in3, mustPrefix(t, "10.0.0.0/23"))
			p25, _ := ExpandRange("10.0.0.0/22^25", ParseOptions{}, 0, 100)
			in3 = append(in3, p25...)
			for _, p := range in3 {
				tr3.Insert(p)
			}

			tr3.Aggregate()
			verifyAggregateEquivalence(t, in3, tr3)

			// Branch 4 (mirror: r.son + l):
			// Right half 10.0.2.0/23 (active) + its 4 /25s (creates r.son [25,25]);
			// Left half 10.0.0.0/23 (glue) + its 4 /25s (l is aggregate [25,25]).
			tr4 := IPv4Tree()
			var in4 []netip.Prefix
			if activeRoot {
				in4 = append(in4, mustPrefix(t, "10.0.0.0/22"))
			}

			in4 = append(in4, mustPrefix(t, "10.0.2.0/23"))
			in4 = append(in4, p25...)
			for _, p := range in4 {
				tr4.Insert(p)
			}

			tr4.Aggregate()
			verifyAggregateEquivalence(t, in4, tr4)
		}
	})
}

func TestHyperAggregate(t *testing.T) {

	t.Parallel()

	// Active /22 + all 4 /24s (which creates son [24,24] during Aggregate)
	// plus an unrelated /24 pair (192.0.2.0/24, 192.0.3.0/24 -> /23).
	tree := IPv4Tree()
	tree.Insert(mustPrefix(t, "10.0.0.0/22"))
	p24, _ := ExpandRange("10.0.0.0/22^24", ParseOptions{}, 0, 100)
	for _, p := range p24 {
		tree.Insert(p)
	}

	tree.Insert(mustPrefix(t, "192.0.2.0/24"))
	tree.Insert(mustPrefix(t, "192.0.3.0/24"))
	tree.Insert(mustPrefix(t, "192.0.2.128/25"))

	tree.Aggregate()
	tree.HyperAggregate()

	want := []Entry{
		{Prefix: mustPrefix(t, "10.0.0.0/22"), IsAggregate: false},
		{Prefix: mustPrefix(t, "192.0.2.0/23"), IsAggregate: false},
	}

	if got := collectEntries(tree); !slices.Equal(got, want) {
		t.Fatalf("HyperAggregate got %v, want %v", got, want)
	}
}

func TestRefineAndRefineLow(t *testing.T) {

	t.Parallel()

	t.Run("refine_upper_only", func(t *testing.T) {

		t.Parallel()
		tree := IPv4Tree()
		tree.Insert(mustPrefix(t, "10.0.0.0/20"))
		tree.Insert(mustPrefix(t, "10.0.1.0/24"))    // left half covered -> glued
		tree.Insert(mustPrefix(t, "10.0.2.0/28"))    // left half >24 -> preserved as-is!
		tree.Insert(mustPrefix(t, "10.0.8.0/24"))    // right half covered -> glued
		tree.Insert(mustPrefix(t, "10.0.12.0/28"))   // right half >24 -> preserved as-is!
		tree.Insert(mustPrefix(t, "192.0.2.0/24"))   // ==24 -> stays exact
		tree.Insert(mustPrefix(t, "192.0.2.0/28"))   // left child under ==24 -> preserved
		tree.Insert(mustPrefix(t, "192.0.2.128/28")) // right child under ==24 -> preserved

		tree.Refine(24)

		want := []Entry{
			{Prefix: mustPrefix(t, "10.0.0.0/20"), IsAggregate: true, AggregateLow: 20, AggregateHi: 24},
			{Prefix: mustPrefix(t, "10.0.2.0/28"), IsAggregate: false},
			{Prefix: mustPrefix(t, "10.0.12.0/28"), IsAggregate: false},
			{Prefix: mustPrefix(t, "192.0.2.0/24"), IsAggregate: false},
			{Prefix: mustPrefix(t, "192.0.2.0/28"), IsAggregate: false},
			{Prefix: mustPrefix(t, "192.0.2.128/28"), IsAggregate: false},
		}

		if got := collectEntries(tree); !slices.Equal(got, want) {
			t.Fatalf("Refine(24) got %v, want %v", got, want)
		}
	})

	t.Run("refine_and_refineLow_combined", func(t *testing.T) {

		t.Parallel()
		transport := IPv4Tree()
		transport.Insert(mustPrefix(t, "81.9.0.0/20"))
		transport.Insert(mustPrefix(t, "81.9.1.0/24"))
		transport.Insert(mustPrefix(t, "81.9.8.0/24"))
		transport.Insert(mustPrefix(t, "81.9.2.0/30"))

		transport.Refine(32)
		transport.RefineLow(29)

		want := []Entry{
			{Prefix: mustPrefix(t, "81.9.0.0/20"), IsAggregate: true, AggregateLow: 29, AggregateHi: 32},
		}

		if got := collectEntries(transport); !slices.Equal(got, want) {
			t.Fatalf("Refine(32)+RefineLow(29) got %v, want %v", got, want)
		}
	})

	t.Run("refineLow_standalone_ipv4_and_ipv6", func(t *testing.T) {

		t.Parallel()
		ipv4 := IPv4Tree()
		ipv4.Insert(mustPrefix(t, "10.0.0.0/22"))
		ipv4.Insert(mustPrefix(t, "10.0.0.0/24"))
		ipv4.Insert(mustPrefix(t, "10.0.1.0/28"))
		ipv4.Insert(mustPrefix(t, "10.0.2.0/24"))
		ipv4.Insert(mustPrefix(t, "10.0.3.0/28"))
		ipv4.Insert(mustPrefix(t, "192.0.2.0/24"))
		ipv4.RefineLow(24)

		wantV4 := []Entry{
			{Prefix: mustPrefix(t, "10.0.0.0/22"), IsAggregate: true, AggregateLow: 24, AggregateHi: 32},
			{Prefix: mustPrefix(t, "10.0.1.0/28"), IsAggregate: false},
			{Prefix: mustPrefix(t, "10.0.3.0/28"), IsAggregate: false},
			{Prefix: mustPrefix(t, "192.0.2.0/24"), IsAggregate: true, AggregateLow: 24, AggregateHi: 32},
		}

		if got := collectEntries(ipv4); !slices.Equal(got, wantV4) {
			t.Fatalf("v4 RefineLow(24) got %v, want %v", got, wantV4)
		}

		ipv6 := IPv6Tree()
		ipv6.Insert(mustPrefix(t, "2001:db8::/32"))
		ipv6.Insert(mustPrefix(t, "2001:db8:1::/48"))
		ipv6.RefineLow(48)

		wantV6 := []Entry{
			{Prefix: mustPrefix(t, "2001:db8::/32"), IsAggregate: true, AggregateLow: 48, AggregateHi: 128},
		}

		if got := collectEntries(ipv6); !slices.Equal(got, wantV6) {
			t.Fatalf("v6 RefineLow(48) got %v, want %v", got, wantV6)
		}
	})
}
