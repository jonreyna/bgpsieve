// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package radix

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
)

func syntheticIPv4Prefixes(n int) []netip.Prefix {

	out := make([]netip.Prefix, n)
	var b [4]byte
	for i := range n {
		// Deterministically generate realistic /16../24 prefixes across unicast space
		// with frequent adjacent sibling pairs to exercise aggregation heavily.
		idx := uint32(i)
		prefixLen := 24
		switch i % 10 {
		case 0:
			prefixLen = 22
		case 1, 2:
			prefixLen = 23
		}

		// Spread across 1.0.0.0 .. 223.255.255.0
		space := (idx / 4) * 4
		v := ((1 + ((space >> 16) % 220)) << 24) | ((space & 0xFFFF) << 8) | ((idx % 4) << 8)
		binary.BigEndian.PutUint32(b[:], v)
		out[i] = netip.PrefixFrom(netip.AddrFrom4(b), prefixLen).Masked()
	}

	return out
}

func syntheticIPv6Prefixes(n int) []netip.Prefix {

	out := make([]netip.Prefix, n)
	var b [16]byte
	for i := range n {
		idx := uint32(i)
		binary.BigEndian.PutUint16(b[0:2], 0x2001)
		binary.BigEndian.PutUint32(b[2:6], idx)
		out[i] = netip.PrefixFrom(netip.AddrFrom16(b), 48).Masked()
	}

	return out
}

func BenchmarkParsePrefix(b *testing.B) {

	b.Run("IPv4_CIDR", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = ParsePrefix("192.0.2.0/24", ParseOptions{})
		}
	})

	b.Run("IPv6_CIDR", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = ParsePrefix("2001:db8:abcd::/48", ParseOptions{})
		}
	})

	b.Run("IPv4_LeadingZero", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = ParsePrefix("02.51.252.0/22", ParseOptions{})
		}
	})

	b.Run("RPSL_Range", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = ExpandRange("10.0.0.0/22^23-24", ParseOptions{}, 0, 100)
		}
	})
}

func BenchmarkRadixInsert(b *testing.B) {

	for _, n := range []int{100, 10_000, 250_000} {
		v4 := syntheticIPv4Prefixes(n)
		b.Run(fmt.Sprintf("IPv4_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				tr := NewIPv4Tree()
				for _, p := range v4 {
					tr.Insert(p)
				}
			}
		})

		v6 := syntheticIPv6Prefixes(n)
		b.Run(fmt.Sprintf("IPv6_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				tr := NewIPv6Tree()
				for _, p := range v6 {
					tr.Insert(p)
				}
			}
		})
	}
}

func BenchmarkRadixClone(b *testing.B) {

	for _, n := range []int{1_000, 50_000, 250_000} {
		tr := NewIPv4Tree()
		for _, p := range syntheticIPv4Prefixes(n) {
			tr.Insert(p)
		}

		b.Run(fmt.Sprintf("IPv4_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				cp := tr.Clone()
				if cp == nil {
					b.Fatal("nil clone")
				}
			}
		})
	}
}

func BenchmarkRadixAggregate(b *testing.B) {

	for _, n := range []int{1_000, 50_000, 250_000} {
		base := NewIPv4Tree()
		for _, p := range syntheticIPv4Prefixes(n) {
			base.Insert(p)
		}

		b.Run(fmt.Sprintf("IPv4_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				cp := base.Clone()
				b.StartTimer()
				cp.Aggregate()
			}
		})
	}
}

func BenchmarkRadixHyperAggregate(b *testing.B) {

	for _, n := range []int{1_000, 50_000, 250_000} {
		base := NewIPv4Tree()
		for _, p := range syntheticIPv4Prefixes(n) {
			base.Insert(p)
		}

		base.Aggregate()
		b.Run(fmt.Sprintf("IPv4_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				cp := base.Clone()
				b.StartTimer()
				cp.HyperAggregate()
			}
		})
	}
}

func BenchmarkRadixRefine(b *testing.B) {

	base := NewIPv4Tree()
	for _, p := range syntheticIPv4Prefixes(50_000) {
		base.Insert(p)
	}

	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		cp := base.Clone()
		b.StartTimer()
		cp.Refine(28)
		cp.RefineLow(24)
	}
}
