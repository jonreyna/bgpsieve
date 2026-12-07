package asn

import (
	"fmt"
	"testing"
)

func BenchmarkSetAddAndIterate(b *testing.B) {

	for _, count := range []int{100, 10_000, 100_000} {
		asns := make([]ASN, count)
		for i := range count {
			// Mix 16-bit and 32-bit ASNs across several sparse high-16 blocks.
			block := uint32(i%8) << 16
			lo := uint32((i * 7) % 65535)
			asns[i] = ASN(block | lo)
		}

		b.Run(fmt.Sprintf("Add_%d", count), func(b *testing.B) {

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

		b.Run(fmt.Sprintf("Iterate_%d", count), func(b *testing.B) {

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
