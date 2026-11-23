package format

import (
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/radix"
)

// TemplateData is the input context passed to startup-loaded [TemplateFormatter]
// templates.
type TemplateData struct {
	// Name is the normalized policy or list name (defaults to [DefaultName]).
	Name string
	// Generation is the requested [Generation] mode.
	Generation Generation
	// IPv6 indicates whether IPv6 is the primary address family.
	IPv6 bool
	// MixedAF indicates whether both IPv4 and IPv6 prefixes are included.
	MixedAF bool
	// ASNumber is the configured peer or replacement ASN.
	ASNumber asn.ASN
	// ASWidth is the configured per-line ASN wrapping width.
	ASWidth int
	// Match is the optional extra match expression.
	Match string
	// V4Entries lists all IPv4 [radix.Entry] values in deterministic pre-order.
	V4Entries []radix.Entry
	// V6Entries lists all IPv6 [radix.Entry] values in deterministic pre-order.
	V6Entries []radix.Entry
	// Entries lists the active prefix entries for the requested address family
	// (V4Entries, V6Entries, or both concatenated when MixedAF is true).
	Entries []radix.Entry
	// ASNs lists all expanded 32-bit ASNs in strictly ascending order.
	ASNs []asn.ASN
}
