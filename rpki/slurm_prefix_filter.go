package rpki

import (
	"net/netip"
)

// SLURMPrefixFilter represents a single RFC 8416 prefixFilter rule.
// At least one of HasPrefix or HasASN is true; when both are true, both must
// match for a VRP to be filtered out.
type SLURMPrefixFilter struct {
	// Prefix filters VRPs equal to or more-specific than Prefix when HasPrefix is true.
	Prefix netip.Prefix
	// HasPrefix reports whether Prefix was specified in the filter.
	HasPrefix bool
	// ASN filters VRPs matching ASN when HasASN is true.
	ASN uint32
	// HasASN reports whether ASN was specified in the filter.
	HasASN bool
	// Comment is the optional human-readable RFC 8416 comment field.
	Comment string
}

// Matches reports whether f matches v under RFC 8416 Section 3.3.1.
func (f SLURMPrefixFilter) Matches(v VRP) bool {

	if f.HasASN && v.ASN != f.ASN {
		return false
	}

	if f.HasPrefix {
		if f.Prefix.Addr().Is6() != v.Prefix.Addr().Is6() {
			return false
		}

		if f.Prefix.Bits() > v.Prefix.Bits() || !f.Prefix.Contains(v.Prefix.Addr()) {
			return false
		}
	}

	return f.HasASN || f.HasPrefix
}
