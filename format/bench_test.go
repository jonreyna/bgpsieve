package format_test

import (
	"context"
	"io"
	"net/netip"
	"testing"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/radix"
)

func BenchmarkFormatVendors10kPrefixes(b *testing.B) {

	b.Run("Emitted10000", func(b *testing.B) { benchmarkVendors(b, 10000) })
	b.Run("Compressed5", func(b *testing.B) { benchmarkVendors(b, 5) })
}

func benchmarkVendors(b *testing.B, expected int) {
	b.Helper()
	tree := radix.NewTree(false)
	for i := range 10000 {
		hi := byte(i >> 8)
		lo := byte(i & 0xff)
		addr := netip.AddrFrom4([4]byte{10, hi, lo, 0})
		tree.Insert(netip.PrefixFrom(addr, 24))
	}

	if expected != 10000 {
		tree.Aggregate()
	}
	if tree.Len() != expected {
		b.Fatalf("rendering %d entries, want %d", tree.Len(), expected)
	}
	res := &format.Result{V4: tree}
	reg := format.DefaultRegistry()

	vendors := []format.Vendor{
		format.VendorCisco,
		format.VendorCiscoXR,
		format.VendorJuniper,
		format.VendorJSON,
		format.VendorBIRD,
		format.VendorOpenBGPD,
		format.VendorNokia,
		format.VendorNokiaMD,
		format.VendorHuawei,
		format.VendorFormat,
	}

	for _, value := range vendors {
		spec, _ := reg.Lookup(value)
		opts := &format.Options{
			Generation:   format.GenPrefixList,
			Name:         "BENCH",
			CustomFormat: "%n/%l\n",
		}

		b.Run(string(value), func(b *testing.B) {

			b.ReportAllocs()
			for b.Loop() {
				if err := spec.Formatter.Format(context.Background(), io.Discard, res, opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkFormatJuniperASList5kASNs(b *testing.B) {

	set := asn.NewSet()
	for i := range uint32(5000) {
		set.Add(asn.ASN(1000 + i*2))
	}

	res := &format.Result{ASNs: set}
	spec, _ := format.DefaultRegistry().Lookup(format.VendorJuniper)
	opts := &format.Options{
		Generation: format.GenASSet,
		Name:       "BENCH_AS",
	}

	b.ReportAllocs()
	for b.Loop() {
		if err := spec.Formatter.Format(context.Background(), io.Discard, res, opts); err != nil {
			b.Fatal(err)
		}
	}
}
