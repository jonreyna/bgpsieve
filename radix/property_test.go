package radix_test

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/jonreyna/bgpsieve/radix"
)

// expandSmallUniverse enumerates every prefix within base (of mask baseBits..maxBits)
// matched by entries. Because maxBits-baseBits <= 4, the universe has at most 31
// prefixes, allowing exact set equality checks against aggregation.
func expandSmallUniverse(entries []radix.Entry, baseAddr uint32, baseBits, maxBits uint8) map[netip.Prefix]bool {

	matched := make(map[netip.Prefix]bool)
	for length := baseBits; length <= maxBits; length++ {
		count := uint32(1) << (length - baseBits)
		step := uint32(1) << (32 - length)
		for i := range count {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], baseAddr+i*step)
			cand := netip.PrefixFrom(netip.AddrFrom4(b), int(length))
			if matchesAnyEntry(entries, cand) {
				matched[cand] = true
			}
		}
	}

	return matched
}

func matchesAnyEntry(entries []radix.Entry, cand netip.Prefix) bool {

	for _, entry := range entries {
		if !entry.IsAggregate {
			if entry.Prefix == cand {
				return true
			}

			continue
		}

		if entry.Prefix.Bits() <= cand.Bits() &&
			entry.Prefix.Contains(cand.Addr()) &&
			cand.Bits() >= int(entry.AggregateLow) &&
			cand.Bits() <= int(entry.AggregateHi) {
			return true
		}
	}

	return false
}

func TestPropertyAggregationExactnessAndOptimality(t *testing.T) {

	t.Parallel()

	// Universe: 192.0.2.0/24 down to /28 (31 distinct prefixes).
	const (
		baseAddr = uint32(192)<<24 | uint32(0)<<16 | uint32(2)<<8
		baseBits = 24
		maxBits  = 28
	)

	var universe []netip.Prefix
	for length := baseBits; length <= maxBits; length++ {
		count := uint32(1) << (length - baseBits)
		step := uint32(1) << (32 - length)
		for i := range count {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], baseAddr+i*step)
			universe = append(universe, netip.PrefixFrom(netip.AddrFrom4(b), length))
		}
	}

	rng := rand.New(rand.NewPCG(20261205, 1))

	for trial := range 250 {
		tree := radix.IPv4Tree()
		inputSet := make(map[netip.Prefix]bool)

		density := 0.1 + 0.8*rng.Float64()
		for _, p := range universe {
			if rng.Float64() < density {
				tree.Insert(p)
				inputSet[p] = true
			}
		}

		tree.Aggregate()
		entries := slices.Collect(tree.Entries())

		// 1. Exactness: the matched prefix set after Aggregate equals inputSet.
		gotSet := expandSmallUniverse(entries, baseAddr, baseBits, maxBits)
		if len(gotSet) != len(inputSet) {
			t.Fatalf("trial %d: exactness mismatch len(got)=%d len(want)=%d\nentries=%+v", trial, len(gotSet), len(inputSet), entries)
		}

		for p := range inputSet {
			if !gotSet[p] {
				t.Fatalf("trial %d: Aggregate dropped prefix %s", trial, p)
			}
		}

		for p := range gotSet {
			if !inputSet[p] {
				t.Fatalf("trial %d: Aggregate admitted unrequested prefix %s", trial, p)
			}
		}

		// 2. Idempotence: aggregating a second time leaves entries unchanged.
		tree.Aggregate()
		afterSecond := slices.Collect(tree.Entries())
		if !slices.Equal(entries, afterSecond) {
			t.Fatalf("trial %d: Aggregate not idempotent:\nfirst:  %+v\nsecond: %+v", trial, entries, afterSecond)
		}

		// 3. No unmerged exact sibling pairs of the same mask length remain.
		exactByPrefix := make(map[netip.Prefix]bool, len(entries))
		for _, e := range entries {
			if !e.IsAggregate {
				exactByPrefix[e.Prefix] = true
			}
		}

		for prefix := range exactByPrefix {
			if prefix.Bits() <= baseBits {
				continue
			}

			var b [4]byte
			raw := binary.BigEndian.Uint32(prefix.Addr().AsSlice())
			siblingRaw := raw ^ (uint32(1) << (32 - prefix.Bits()))
			binary.BigEndian.PutUint32(b[:], siblingRaw)
			sibling := netip.PrefixFrom(netip.AddrFrom4(b), prefix.Bits())
			if exactByPrefix[sibling] {
				t.Fatalf("trial %d: Aggregate missed sibling pair %s and %s", trial, prefix, sibling)
			}
		}
	}
}

func TestPropertyOrderIndependenceAndDeterminism(t *testing.T) {

	t.Parallel()

	rng := rand.New(rand.NewPCG(20261205, 2))

	for trial := range 100 {
		n := 5 + rng.IntN(40)
		prefixes := make([]netip.Prefix, 0, n)
		for range n {
			var b [4]byte
			// Pick from 198.51.100.0/22 space so merges happen frequently.
			offset := uint32(rng.IntN(1024))
			binary.BigEndian.PutUint32(b[:], (uint32(198)<<24|uint32(51)<<16|uint32(100)<<8)+offset)
			bits := 22 + rng.IntN(11) // /22../32
			prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4(b), bits).Masked())
		}

		build := func(order []netip.Prefix) []radix.Entry {

			tree := radix.IPv4Tree()
			for _, p := range order {
				tree.Insert(p)
			}

			tree.Aggregate()
			return slices.Collect(tree.Entries())
		}

		first := build(prefixes)
		second := build(prefixes)
		if !slices.Equal(first, second) {
			t.Fatalf("trial %d: non-deterministic Aggregate output", trial)
		}

		shuffled := slices.Clone(prefixes)
		rng.Shuffle(len(shuffled), func(i, j int) {
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		})

		gotShuffled := build(shuffled)
		if !slices.Equal(first, gotShuffled) {
			t.Fatalf("trial %d: Aggregate depended on insertion order:\norig:     %+v\nshuffled: %+v", trial, first, gotShuffled)
		}
	}
}

func TestPropertyIPv6AggregationOrderIndependence(t *testing.T) {

	t.Parallel()

	rng := rand.New(rand.NewPCG(20261205, 3))

	for trial := range 50 {
		n := 5 + rng.IntN(30)
		prefixes := make([]netip.Prefix, 0, n)
		for range n {
			var data [16]byte
			data[0] = 0x20
			data[1] = 0x01
			data[2] = 0x0d
			data[3] = 0xb8
			data[4] = byte(rng.IntN(16))
			data[5] = byte(rng.IntN(256))
			bits := 36 + rng.IntN(13) // /36../48
			prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom16(data), bits).Masked())
		}

		run := func(list []netip.Prefix) []radix.Entry {

			tree := radix.IPv6Tree()
			for _, p := range list {
				tree.Insert(p)
			}

			tree.Aggregate()
			return slices.Collect(tree.Entries())
		}

		baseline := run(prefixes)
		shuffled := slices.Clone(prefixes)
		rng.Shuffle(len(shuffled), func(i, j int) {
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		})

		if got := run(shuffled); !slices.Equal(baseline, got) {
			t.Fatalf("trial %d: IPv6 Aggregate order mismatch", trial)
		}
	}
}
