package rpki

import (
	"cmp"
	"net/netip"

	"github.com/jonreyna/bgpsieve/asn"
)

// VRP represents a single Validated ROA Payload entry (RFC 6811).
// ASN == 0 represents an AS0 ROA (RFC 6483 / RFC 7607), which covers prefixes
// and renders any announcing ASN Invalid.
type VRP struct {
	// Prefix is the canonical masked IPv4 or IPv6 ROA prefix.
	Prefix netip.Prefix
	// MaxLength is the maximum permitted route prefix length (>= Prefix.Bits()).
	MaxLength uint8
	// ASN is the authorized origin Autonomous System Number (0 for AS0 VRPs).
	ASN asn.ASN
	// TA is the optional Trust Anchor label (for example, "arin" or "ripe").
	TA string
}

// Normalize validates and canonicalizes v, returning the normalized VRP and
// true if well-formed, or a zero VRP and false if malformed.
//
// When v.MaxLength is zero and v.Prefix.Bits() > 0, MaxLength defaults to
// uint8(v.Prefix.Bits()). A MaxLength shorter than the prefix length or longer
// than the address family's bit width (32 for IPv4, 128 for IPv6) is rejected.
func (vrp VRP) Normalize() (VRP, bool) {

	if !vrp.Prefix.IsValid() {
		return VRP{}, false
	}

	prefix := vrp.Prefix.Masked()
	bits := prefix.Bits()
	maxBits := 32
	if prefix.Addr().Is6() {
		maxBits = 128
	}

	if bits < 0 || bits > maxBits {
		return VRP{}, false
	}

	mlVal := vrp.MaxLength
	if mlVal == 0 && bits > 0 {
		mlVal = uint8(bits) //nolint:gosec // bits is verified 0..128.
	}

	if int(mlVal) < bits || int(mlVal) > maxBits {
		return VRP{}, false
	}

	return VRP{
		Prefix:    prefix,
		MaxLength: mlVal,
		ASN:       vrp.ASN,
		TA:        vrp.TA,
	}, true
}

// Covers reports whether v.Prefix covers p (same address family, v.Prefix is
// equal to or less-specific than p, and v.Prefix contains p.Addr()).
func (vrp VRP) Covers(prefix netip.Prefix) bool {

	if !vrp.Prefix.IsValid() || !prefix.IsValid() {
		return false
	}

	if vrp.Prefix.Addr().Is6() != prefix.Addr().Is6() {
		return false
	}

	return vrp.Prefix.Bits() <= prefix.Bits() && vrp.Prefix.Contains(prefix.Addr())
}

func compareVRP(first, second VRP) int {

	if first.Prefix.Addr().Is6() != second.Prefix.Addr().Is6() {
		if !first.Prefix.Addr().Is6() {
			return -1
		}

		return 1
	}

	if c := first.Prefix.Addr().Compare(second.Prefix.Addr()); c != 0 {
		return c
	}

	if c := cmp.Compare(first.Prefix.Bits(), second.Prefix.Bits()); c != 0 {
		return c
	}

	if c := cmp.Compare(first.MaxLength, second.MaxLength); c != 0 {
		return c
	}

	if c := cmp.Compare(first.ASN, second.ASN); c != 0 {
		return c
	}

	return cmp.Compare(first.TA, second.TA)
}
