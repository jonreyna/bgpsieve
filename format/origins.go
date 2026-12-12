package format

import (
	"iter"
	"net/netip"

	"github.com/jonreyna/bgpsieve/asn"
)

// Origins provides a read-only view of retained input origins before aggregation.
// Returned records are independent copies.
type Origins interface {
	// Lookup returns the origins for a masked prefix and whether it exists.
	Lookup(prefix netip.Prefix) (asn.OriginInfo, bool)
	// All visits prefixes in canonical order.
	All() iter.Seq2[netip.Prefix, asn.OriginInfo]
	// Len returns the number of indexed prefixes.
	Len() int
}
