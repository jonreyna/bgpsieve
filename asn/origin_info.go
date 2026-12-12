package asn

import "slices"

// OriginInfo records the originating ASNs and provenance sources collected for
// a single canonical prefix during IRR expansion.
type OriginInfo struct {
	// ASNs holds the sorted, deduplicated 32-bit ASNs that originated this prefix.
	// An empty slice with Unknown == true represents an origin-unknown prefix
	// (such as a static prefix or route-set member).
	ASNs []ASN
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
