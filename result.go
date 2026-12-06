package bgpsieve

import (
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/radix"
)

// Result holds the transformed prefix trees, ASN set, origin index, and
// statistics produced by [Transformer.Transform] and [Generator.Generate].
type Result struct {
	// V4 contains the transformed IPv4 prefix tree, or nil if IPv4 was not requested.
	V4 *radix.Tree
	// V6 contains the transformed IPv6 prefix tree, or nil if IPv6 was not requested.
	V6 *radix.Tree
	// ASNs contains the expanded 32-bit ASN set.
	ASNs *asn.Set
	// Origins maps retained prefixes to their originating ASNs and provenance
	// sources.
	Origins *expander.OriginIndex
	// Stats summarizes prefix, ASN, transform, and upstream IRRd metrics.
	Stats ExpansionStats
}
