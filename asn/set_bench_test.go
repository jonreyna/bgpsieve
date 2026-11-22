// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package asn

import (
	"fmt"
	"testing"
)

func BenchmarkSetAddAndIterate(b *testing.B) {

	for _, n := range []int{100, 10_000, 100_000} {
		asns := make([]ASN, n)
		for i := range n {
			// Mix 16-bit and 32-bit ASNs across several sparse high-16 blocks.
			block := uint32(i%8) << 16
			lo := uint32((i * 7) % 65535)
			asns[i] = ASN(block | lo)
		}

		b.Run(fmt.Sprintf("Add_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s := NewSet()
				for _, a := range asns {
					s.Add(a)
				}
			}
		})

		populated := NewSet()
		for _, a := range asns {
			populated.Add(a)
		}

		b.Run(fmt.Sprintf("Iterate_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			var sum uint64
			for b.Loop() {
				for a := range populated.All() {
					sum += uint64(a)
				}
			}

			_ = sum
		})
	}
}
