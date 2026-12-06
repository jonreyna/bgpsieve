package rpki

import (
	"cmp"
	"net/netip"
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
	ASN uint32
	// TA is the optional Trust Anchor label (for example, "arin" or "ripe").
	TA string
}

// Normalize validates and canonicalizes v, returning the normalized VRP and
// true if well-formed, or a zero VRP and false if malformed.
//
// When v.MaxLength is zero and v.Prefix.Bits() > 0, MaxLength defaults to
// uint8(v.Prefix.Bits()). A MaxLength shorter than the prefix length or longer
// than the address family's bit width (32 for IPv4, 128 for IPv6) is rejected.
func (v VRP) Normalize() (VRP, bool) {

	if !v.Prefix.IsValid() {
		return VRP{}, false
	}

	p := v.Prefix.Masked()
	bits := p.Bits()
	maxBits := 32
	if p.Addr().Is6() {
		maxBits = 128
	}

	if bits < 0 || bits > maxBits {
		return VRP{}, false
	}

	ml := v.MaxLength
	if ml == 0 && bits > 0 {
		ml = uint8(bits) //nolint:gosec // bits is verified 0..128.
	}

	if int(ml) < bits || int(ml) > maxBits {
		return VRP{}, false
	}

	return VRP{
		Prefix:    p,
		MaxLength: ml,
		ASN:       v.ASN,
		TA:        v.TA,
	}, true
}

// Covers reports whether v.Prefix covers p (same address family, v.Prefix is
// equal to or less-specific than p, and v.Prefix contains p.Addr()).
func (v VRP) Covers(p netip.Prefix) bool {

	if !v.Prefix.IsValid() || !p.IsValid() {
		return false
	}

	if v.Prefix.Addr().Is6() != p.Addr().Is6() {
		return false
	}

	return v.Prefix.Bits() <= p.Bits() && v.Prefix.Contains(p.Addr())
}

func compareVRP(a, b VRP) int {

	if a.Prefix.Addr().Is6() != b.Prefix.Addr().Is6() {
		if !a.Prefix.Addr().Is6() {
			return -1
		}

		return 1
	}

	if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
		return c
	}

	if c := cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()); c != 0 {
		return c
	}

	if c := cmp.Compare(a.MaxLength, b.MaxLength); c != 0 {
		return c
	}

	if c := cmp.Compare(a.ASN, b.ASN); c != 0 {
		return c
	}

	return cmp.Compare(a.TA, b.TA)
}
