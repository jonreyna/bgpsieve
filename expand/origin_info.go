package expand

import (
	"slices"

	"github.com/jonreyna/bgpsieve/asn"
)

const (
	// OriginSourceIRR marks a prefix learned from an unpinned IRR query.
	OriginSourceIRR = "IRR"
	// OriginSourceStatic marks a prefix supplied directly on the command line or API.
	OriginSourceStatic = "static"
	// OriginSourceRouteSet marks a prefix expanded from an RPSL route-set.
	OriginSourceRouteSet = "route-set"
	// OriginSourceRPKI marks a prefix synthesized from a Valid RPKI ROA.
	OriginSourceRPKI = "RPKI"
)

// OriginInfo records the originating ASNs and provenance sources collected for
// a single canonical prefix during IRR expansion.
type OriginInfo struct {
	// ASNs holds the sorted, deduplicated 32-bit ASNs that originated this prefix.
	// An empty slice with Unknown == true represents an origin-unknown prefix
	// (such as a static prefix or route-set member).
	ASNs []asn.ASN
	// Unknown reports whether this prefix was also supplied without a known
	// origin ASN (for example, as a static prefix, route-set member, or !a reply).
	Unknown bool
	// Sources holds the sorted, deduplicated provenance labels (such as "RIPE",
	// "IRR", "static", "route-set", or "RPKI").
	Sources []string
}

// Clone returns a deep copy of o so callers may inspect or mutate slices safely.
func (info OriginInfo) Clone() OriginInfo {

	return OriginInfo{
		ASNs:    slices.Clone(info.ASNs),
		Unknown: info.Unknown,
		Sources: slices.Clone(info.Sources),
	}
}
