package radix

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func FuzzParsePrefix(f *testing.F) {

	seeds := []string{
		"192.0.2.0/24",
		"10.11.12.13/24",
		"02.51.252.0/22",
		"010.0.0.0/8",
		"192.0.2.1",
		"0.0.0.0/0",
		"2001:db8::/32",
		"2620:74:14::/48  ",
		"::/0",
		"fe80::1%eth0/64",
		"10.0.0.0/33",
		"10.0.0.0/-1",
		"",
		"garbage",
	}

	for _, s := range seeds {
		f.Add(s, false)
		f.Add(s, true)
	}

	f.Fuzz(func(t *testing.T, input string, compatClamp bool) {

		opts := ParseOptions{CompatClampMasklen: compatClamp}
		prefix, err := ParsePrefix(input, opts)
		if err != nil {
			return
		}

		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Zone() != "" {
			t.Fatalf("ParsePrefix(%q, %+v) returned non-canonical prefix %v", input, opts, prefix)
		}

		roundTrip, err := ParsePrefix(prefix.String(), opts)
		if err != nil || roundTrip != prefix {
			t.Fatalf("round-trip failed for %q -> %s: got (%s, %v)", input, prefix, roundTrip, err)
		}
	})
}

func FuzzParsePrefixRange(f *testing.F) {

	seeds := []string{
		"10.0.0.0/22^24",
		"10.0.0.0/22^23-24",
		"10.0.0.0/24^+",
		"10.0.0.0/24^-",
		"0.0.0.0/0^0-32",
		"2001:db8::/32^33-35",
		"::/0^+",
		"192.0.2.1/32^-",
		"bad^range",
	}

	for _, s := range seeds {
		f.Add(s, uint8(0))
		f.Add(s, uint8(24))
	}

	const maxExpanded = 4096

	f.Fuzz(func(t *testing.T, input string, maxLen uint8) {

		prefixes, err := ExpandRange(input, ParseOptions{}, maxLen, maxExpanded)
		if err != nil {
			return
		}

		if len(prefixes) > maxExpanded {
			t.Fatalf("ExpandRange(%q) returned %d prefixes > cap %d", input, len(prefixes), maxExpanded)
		}

		for _, prefix := range prefixes {
			if !prefix.IsValid() || prefix != prefix.Masked() {
				t.Fatalf("ExpandRange(%q) emitted invalid/unmasked prefix %v", input, prefix)
			}

			if maxLen > 0 && uint8(prefix.Bits()) > maxLen {
				t.Fatalf("ExpandRange(%q, maxLen=%d) emitted %s exceeding maxLen", input, maxLen, prefix)
			}
		}
	})
}

// FuzzRadixAggregationInvariants proves two mathematical properties across
// millions of randomly constructed IPv4 and IPv6 prefix trees:
//
//  1. Aggregate() Exactness: for every prefix q in the original set and every
//     probe supernet, sibling, or child prefix q, q is in the original set if
//     and only if at least one emitted Entry from Aggregate() matches q.
//  2. HyperAggregate() Coverage & Minimality: every original prefix is covered
//     by at least one emitted supernet, no emitted Entry has IsAggregate set,
//     and no emitted supernet is covered by another emitted supernet.
func FuzzRadixAggregationInvariants(f *testing.F) {

	f.Add(false, []byte{0x00, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x04, 0x00, 0x02})
	f.Add(false, []byte{0x00, 0x02, 0x00, 0x04, 0x10, 0x04, 0x20, 0x04, 0x30, 0x04})
	f.Add(true, []byte{0x00, 0x02, 0x00, 0x03, 0x40, 0x03, 0x80, 0x03, 0xc0, 0x03})

	f.Fuzz(func(t *testing.T, ipv6 bool, data []byte) {

		if len(data) < 2 {
			return
		}

		// Decode pairs of bytes into prefixes concentrated inside a 6-bit
		// binary subtree (/16../22 for IPv4, /32../38 for IPv6) so trees are
		// dense and aggressively trigger all 5 Aggregate branches & son chains.
		origSet := make(map[netip.Prefix]struct{}, len(data)/2)
		tree := NewTree(ipv6)

		for i := 0; i+1 < len(data) && len(origSet) < 64; i += 2 {
			offset := (data[i] & 0x3F) << 2
			depth := int(data[i+1] % 7) // 0..6 bits below base prefix

			var prefix netip.Prefix
			if !ipv6 {
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], (10<<24)|uint32(offset)<<8)
				prefix = netip.PrefixFrom(netip.AddrFrom4(b), 16+depth).Masked()
			} else {
				var b [16]byte
				b[0] = 0x20
				b[1] = 0x01
				b[4] = offset
				prefix = netip.PrefixFrom(netip.AddrFrom16(b), 32+depth).Masked()
			}

			origSet[prefix] = struct{}{}
			tree.Insert(prefix)
		}

		if len(origSet) == 0 {
			return
		}

		// Verify Aggregate() mathematical equivalence.
		aggTree := tree.Clone()
		aggTree.Aggregate()
		aggEntries := collectEntries(aggTree)

		if aggTree.Len() != len(aggEntries) {
			t.Fatalf("Len()=%d != len(Entries())=%d", aggTree.Len(), len(aggEntries))
		}

		matchesAgg := func(q netip.Prefix) bool {

			for _, e := range aggEntries {
				if e.Matches(q) {
					return true
				}
			}

			return false
		}

		// Exhaustively check EVERY prefix in the dense 6-bit universe (127 probes).
		baseBits := 16
		if ipv6 {
			baseBits = 32
		}

		for depth := range 7 {
			bitsLen := baseBits + depth
			count := 1 << depth
			step := uint32(1) << (6 - depth)
			for idx := range count {
				off := uint8(uint32(idx) * step << 2)
				var query netip.Prefix
				if !ipv6 {
					var b [4]byte
					binary.BigEndian.PutUint32(b[:], (10<<24)|uint32(off)<<8)
					query = netip.PrefixFrom(netip.AddrFrom4(b), bitsLen).Masked()
				} else {
					var b [16]byte
					b[0] = 0x20
					b[1] = 0x01
					b[4] = off
					query = netip.PrefixFrom(netip.AddrFrom16(b), bitsLen).Masked()
				}

				_, want := origSet[query]
				if got := matchesAgg(query); got != want {
					t.Fatalf("Aggregate equivalence violated for ipv6=%v probe=%s: got=%v want=%v; orig=%v; entries=%v",
						ipv6, query, got, want, origSet, aggEntries)
				}
			}
		}

		// Verify HyperAggregate() coverage & minimality invariants.
		hyperTree := aggTree.Clone()
		hyperTree.HyperAggregate()
		hyperEntries := collectEntries(hyperTree)

		for _, e := range hyperEntries {
			if e.IsAggregate {
				t.Fatalf("HyperAggregate emitted aggregate range entry %+v", e)
			}
		}

		for orig := range origSet {
			covered := false
			for _, e := range hyperEntries {
				if orig.Bits() >= e.Prefix.Bits() && e.Prefix.Contains(orig.Addr()) {
					covered = true
					break
				}
			}

			if !covered {
				t.Fatalf("HyperAggregate dropped coverage of %s; entries=%v", orig, hyperEntries)
			}
		}

		for i, first := range hyperEntries {
			for j, second := range hyperEntries {
				if i == j {
					continue
				}

				if second.Prefix.Bits() >= first.Prefix.Bits() && first.Prefix.Contains(second.Prefix.Addr()) {
					t.Fatalf("HyperAggregate emitted redundant covered prefix %s under %s", second.Prefix, first.Prefix)
				}
			}
		}
	})
}
