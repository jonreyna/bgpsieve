package rpki

import (
	"net/netip"

	"github.com/jonreyna/bgpsieve/asn"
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
	ASN asn.ASN
	// HasASN reports whether ASN was specified in the filter.
	HasASN bool
	// Comment is the optional human-readable RFC 8416 comment field.
	Comment string
}

// Matches reports whether f matches v under RFC 8416 Section 3.3.1.
func (filter SLURMPrefixFilter) Matches(value VRP) bool {

	if filter.HasASN && value.ASN != filter.ASN {
		return false
	}

	if filter.HasPrefix {
		if filter.Prefix.Addr().Is6() != value.Prefix.Addr().Is6() {
			return false
		}

		if filter.Prefix.Bits() > value.Prefix.Bits() || !filter.Prefix.Contains(value.Prefix.Addr()) {
			return false
		}
	}

	return filter.HasASN || filter.HasPrefix
}
