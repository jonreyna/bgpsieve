package rpki_test

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/jonreyna/bgpsieve/asn"

	"github.com/jonreyna/bgpsieve/rpki"
)

func TestRFC6811TruthTable(t *testing.T) {

	t.Parallel()

	table := rpki.NewTable([]rpki.VRP{
		// Exact /24 for AS100 (default maxLength = 24).
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 100, TA: "arin"},
		// /22 with maxLength 24 for AS200.
		{Prefix: netip.MustParsePrefix("198.51.100.0/22"), MaxLength: 24, ASN: 200, TA: "ripe"},
		// Overlapping /22 for AS300 (maxLength 22) + more-specific /24 for AS301 (maxLength 24).
		{Prefix: netip.MustParsePrefix("203.0.112.0/22"), MaxLength: 22, ASN: 300, TA: "apnic"},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), MaxLength: 24, ASN: 301, TA: "apnic"},
		// AS0 VRP covering 198.18.0.0/16.
		{Prefix: netip.MustParsePrefix("198.18.0.0/16"), MaxLength: 24, ASN: 0, TA: "arin"},
		// AS0 VRP AND Valid AS400 VRP on 198.19.0.0/24 -> AS400 must be Valid, AS401 Invalid.
		{Prefix: netip.MustParsePrefix("198.19.0.0/24"), MaxLength: 24, ASN: 0, TA: "arin"},
		{Prefix: netip.MustParsePrefix("198.19.0.0/24"), MaxLength: 24, ASN: 400, TA: "arin"},
		// Host /32 VRP.
		{Prefix: netip.MustParsePrefix("192.0.2.1/32"), MaxLength: 32, ASN: 500, TA: "arin"},
		// IPv6 /32 with maxLength 48 and /128 host VRP.
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), MaxLength: 48, ASN: 64500, TA: "ripe"},
		{Prefix: netip.MustParsePrefix("2001:db8::1/128"), MaxLength: 128, ASN: 64501, TA: "ripe"},
	}, nil)

	cases := []struct {
		name   string
		prefix string
		origin asn.ASN
		want   rpki.State
	}{
		{name: "exact_match_default_maxlen", prefix: "192.0.2.0/24", origin: 100, want: rpki.Valid},
		{name: "more_specific_exceeds_default_maxlen", prefix: "192.0.2.0/25", origin: 100, want: rpki.Invalid},
		{name: "more_specific_within_maxlen", prefix: "198.51.100.0/24", origin: 200, want: rpki.Valid},
		{name: "more_specific_exceeds_maxlen", prefix: "198.51.100.0/25", origin: 200, want: rpki.Invalid},
		{name: "covered_wrong_asn", prefix: "198.51.100.0/24", origin: 999, want: rpki.Invalid},
		{name: "two_covering_vrps_one_invalid_one_valid", prefix: "203.0.113.0/24", origin: 301, want: rpki.Valid},
		{name: "two_covering_vrps_both_invalid", prefix: "203.0.113.0/24", origin: 300, want: rpki.Invalid},
		{name: "as0_vrp_invalidates_normal_asn", prefix: "198.18.1.0/24", origin: 100, want: rpki.Invalid},
		{name: "as0_vrp_never_validates_origin_zero", prefix: "198.18.1.0/24", origin: 0, want: rpki.Invalid},
		{name: "as0_plus_valid_vrp_validates_authorized_asn", prefix: "198.19.0.0/24", origin: 400, want: rpki.Valid},
		{name: "as0_plus_valid_vrp_invalidates_other_asn", prefix: "198.19.0.0/24", origin: 401, want: rpki.Invalid},
		{name: "uncovered_prefix_notfound", prefix: "100.64.0.0/24", origin: 100, want: rpki.NotFound},
		{name: "less_specific_than_vrp_notfound", prefix: "192.0.0.0/22", origin: 100, want: rpki.NotFound},
		{name: "ipv4_host_32_valid", prefix: "192.0.2.1/32", origin: 500, want: rpki.Valid},
		{name: "ipv4_host_32_covered_by_24_wrong_asn", prefix: "192.0.2.2/32", origin: 500, want: rpki.Invalid},
		{name: "ipv6_within_maxlen_valid", prefix: "2001:db8:abcd::/48", origin: 64500, want: rpki.Valid},
		{name: "ipv6_exceeds_maxlen_invalid", prefix: "2001:db8:abcd::/49", origin: 64500, want: rpki.Invalid},
		{name: "ipv6_host_128_valid", prefix: "2001:db8::1/128", origin: 64501, want: rpki.Valid},
		{name: "ipv6_uncovered_notfound", prefix: "2001:db9::/32", origin: 64500, want: rpki.NotFound},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			p := netip.MustParsePrefix(test.prefix)
			if got := table.Validate(p, test.origin); got != test.want {
				t.Errorf("Validate(%s, AS%d) = %s, want %s", test.prefix, test.origin, got, test.want)
			}

			detail := table.ValidateDetail(p, test.origin)
			if detail.State != test.want {
				t.Errorf("ValidateDetail(%s, AS%d).State = %s, want %s", test.prefix, test.origin, detail.State, test.want)
			}

			if test.want == rpki.Valid && detail.Matched == nil {
				t.Errorf("ValidateDetail(%s, AS%d) returned Valid with nil Matched VRP", test.prefix, test.origin)
			}

			if test.want == rpki.NotFound && len(detail.Covering) != 0 {
				t.Errorf("ValidateDetail(%s, AS%d) returned NotFound with %d covering VRPs", test.prefix, test.origin, len(detail.Covering))
			}
		})
	}

	// Default /0 VRP edge case.
	t.Run("slash_zero_vrp", func(t *testing.T) {

		t.Parallel()

		t0Val := rpki.NewTable([]rpki.VRP{
			{Prefix: netip.MustParsePrefix("0.0.0.0/0"), MaxLength: 0, ASN: 65000},
		}, nil)

		if got := t0Val.Validate(netip.MustParsePrefix("0.0.0.0/0"), 65000); got != rpki.Valid {
			t.Errorf("/0 valid = %s, want Valid", got)
		}

		if got := t0Val.Validate(netip.MustParsePrefix("192.0.2.0/24"), 65000); got != rpki.Invalid {
			t.Errorf("/24 under /0 maxLength=0 = %s, want Invalid", got)
		}
	})
}

// linearValidate is a slow, obviously correct reference implementation of
// RFC 6811 Route Origin Validation used for property-based cross-checks.
func linearValidate(vrps []rpki.VRP, prefix netip.Prefix, origin asn.ASN) rpki.State {

	prefix = prefix.Masked()
	covered := false
	for _, raw := range vrps {
		value, ok := raw.Normalize()
		if !ok || !value.Covers(prefix) {
			continue
		}

		covered = true
		if origin != 0 && value.ASN == origin && prefix.Bits() <= int(value.MaxLength) {
			return rpki.Valid
		}
	}

	if covered {
		return rpki.Invalid
	}

	return rpki.NotFound
}

func TestPropertyValidateMatchesLinearOracle(t *testing.T) {

	t.Parallel()

	rng := rand.New(rand.NewPCG(20261206, 1))

	for trial := range 100 {
		nVRPs := 1 + rng.IntN(40)
		vrps := make([]rpki.VRP, 0, nVRPs)
		for range nVRPs {
			if rng.IntN(2) == 0 {
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], (uint32(198)<<24|uint32(51)<<16|uint32(100)<<8)+uint32(rng.IntN(256)))
				bits := 22 + rng.IntN(11)
				ml := bits + rng.IntN(33-bits)
				vrps = append(vrps, rpki.VRP{
					Prefix:    netip.PrefixFrom(netip.AddrFrom4(b), bits).Masked(),
					MaxLength: uint8(ml),
					ASN:       asn.ASN(rng.IntN(5)), // includes AS0!
				})
			} else {
				var data [16]byte
				data[0], data[1], data[2], data[3] = 0x20, 0x01, 0x0d, 0xb8
				data[4] = byte(rng.IntN(8))
				bits := 32 + rng.IntN(17)
				ml := bits + rng.IntN(49-bits)
				vrps = append(vrps, rpki.VRP{
					Prefix:    netip.PrefixFrom(netip.AddrFrom16(data), bits).Masked(),
					MaxLength: uint8(ml),
					ASN:       asn.ASN(rng.IntN(5)),
				})
			}
		}

		table := rpki.NewTable(vrps, nil)

		// Check shuffled order builds an identical canonical table.
		shuffled := append([]rpki.VRP(nil), vrps...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		tableShuffled := rpki.NewTable(shuffled, nil)

		for range 50 {
			var prefix netip.Prefix
			if rng.IntN(2) == 0 {
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], (uint32(198)<<24|uint32(51)<<16|uint32(100)<<8)+uint32(rng.IntN(256)))
				prefix = netip.PrefixFrom(netip.AddrFrom4(b), 22+rng.IntN(11)).Masked()
			} else {
				var b [16]byte
				b[0], b[1], b[2], b[3] = 0x20, 0x01, 0x0d, 0xb8
				b[4] = byte(rng.IntN(8))
				prefix = netip.PrefixFrom(netip.AddrFrom16(b), 32+rng.IntN(17)).Masked()
			}

			origin := asn.ASN(rng.IntN(6))
			want := linearValidate(vrps, prefix, origin)
			got := table.Validate(prefix, origin)
			gotShuffled := tableShuffled.Validate(prefix, origin)
			if got != want || gotShuffled != want {
				t.Fatalf("trial %d (%s, AS%d): got=%s shuffled=%s want=%s", trial, prefix, origin, got, gotShuffled, want)
			}
		}
	}
}
