package bgpsieve_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expand"
	"github.com/jonreyna/bgpsieve/radix"
	"github.com/jonreyna/bgpsieve/rpki"
)

// Compare the union of all emitted rules with a flat scan of the input routes
// and authorizations. No radix operation or table query computes the answer.
func TestPermittedRoutes(t *testing.T) {
	t.Parallel()
	for _, base := range []string{"192.0.2.0/29", "2001:db8::/125"} {
		t.Run(base, func(t *testing.T) {
			t.Parallel()
			parent := netip.MustParsePrefix(base)
			width := uint8(parent.Addr().BitLen())
			left := netip.PrefixFrom(parent.Addr(), parent.Bits()+1)
			right := netip.PrefixFrom(parent.Addr().Next().Next().Next().Next(), parent.Bits()+1)
			routes := []netip.Prefix{parent, left, right}
			for _, records := range [][]rpki.VRP{
				nil,
				{{Prefix: parent, ASN: 200, MaxLength: width - 3}, {Prefix: left, ASN: 100, MaxLength: width - 1}, {Prefix: right, ASN: 101, MaxLength: width - 2}},
				{{Prefix: left, ASN: 100, MaxLength: width}},
				{{Prefix: parent, ASN: 100, MaxLength: width - 2}, {Prefix: right, ASN: 101, MaxLength: width}},
			} {
				for mask := 1; mask < 8; mask++ {
					selected := make(map[netip.Prefix][]asn.ASN)
					for index, prefix := range routes {
						if mask&(1<<index) != 0 {
							selected[prefix] = [][]asn.ASN{{100}, {100, 200}, {101}}[index]
						}
					}
					for _, bounds := range [][2]uint8{{0, 0}, {0, width - 1}, {width - 2, width - 2}, {width - 2, width}, {width - 1, width}} {
						checkPermittedRoutes(t, parent, selected, records, bounds)
					}
				}
			}
		})
	}
}

func checkPermittedRoutes(t *testing.T, parent netip.Prefix, selected map[netip.Prefix][]asn.ASN, records []rpki.VRP, bounds [2]uint8) {
	t.Helper()
	raw := &bgpsieve.RawResult{Origins: expand.NewOriginIndex()}
	tree := radix.IPv4Tree()
	if parent.Addr().Is6() {
		tree = radix.IPv6Tree()
		raw.V6 = tree
	} else {
		raw.V4 = tree
	}
	for prefix, origins := range selected {
		tree.Insert(prefix)
		for _, origin := range origins {
			raw.Origins.AddOrigin(prefix, origin, expand.OriginSourceIRR)
		}
	}
	opts := &bgpsieve.TransformOptions{Aggregate: true, RPKITable: rpki.NewTable(records, nil), RPKIDropInvalid: true, RefineLow: bounds[0], RefineHigh: bounds[1]}
	result, err := bgpsieve.DefaultTransformer().Transform(t.Context(), raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	entries := append(collectTreeEntries(result.V4), collectTreeEntries(result.V6)...)
	addr := parent.Addr()
	for range 16 {
		for length := parent.Bits() - 1; length <= addr.BitLen(); length++ {
			query := netip.PrefixFrom(addr, length).Masked()
			got := slices.ContainsFunc(entries, func(rule radix.Entry) bool { return rule.Matches(query) })
			want := false
			for prefix, origins := range selected {
				if flatPermit(prefix, query, origins, records, bounds) {
					want = true
					break
				}
			}
			if got != want {
				t.Fatalf("route %s got %v want %v for %v, authorizations %v, bounds %v, rules %v", query, got, want, selected, records, bounds, entries)
			}
		}
		addr = addr.Next()
	}
}

func flatPermit(prefix, query netip.Prefix, origins []asn.ASN, records []rpki.VRP, bounds [2]uint8) bool {
	if query.Bits() < max(prefix.Bits(), int(bounds[0])) || !prefix.Contains(query.Addr()) {
		return false
	}
	high := max(prefix.Bits(), int(bounds[1]))
	covered := false
	authorized := -1
	for _, record := range records {
		if record.Prefix.Bits() <= prefix.Bits() && record.Prefix.Contains(prefix.Addr()) {
			covered = true
			if slices.Contains(origins, record.ASN) {
				authorized = max(authorized, int(record.MaxLength))
			}
		}
	}
	if covered {
		return query.Bits() <= min(high, authorized)
	}
	// With no covering authorization, a single range must stop before the
	// first descendant authorization anywhere inside the input network.
	for _, record := range records {
		if prefix.Contains(record.Prefix.Addr()) {
			high = min(high, record.Prefix.Bits()-1)
		}
	}
	return query.Bits() <= high
}
