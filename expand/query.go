package expand

import "github.com/jonreyna/bgpsieve/radix"

// Query configures a single IRR expansion executed by [Engine.Expand].
type Query struct {
	// Backend is the logical IRRd backend name forwarded to [irrd.BatchRequest].
	Backend string
	// Addr is the target IRRd server address ("host", "host:port", or "[::1]:port").
	Addr string
	// Sources is the ordered list of IRR database sources (e.g., RIPE, APNIC, RADB).
	// When empty, the IRRd server's default source list is used.
	Sources []string
	// Objects is the list of IRR objects to expand: AS-SETs ("AS-ELTEL",
	// "AS20597:AS-CUSTOMERS"), ROUTE-SETs ("RS-EXAMPLE", "AS20597:RS-ROUTES"),
	// source-pinned objects ("RIPE::AS-ELTEL", "RIPE::AS20597"), ASNs
	// ("AS20597", "AS3.10"), CIDR prefixes ("192.0.2.0/24"), or RPSL prefix
	// ranges ("192.0.2.0/24^25-26").
	Objects []string
	// TrackRoots records separately whether each requested object supplied
	// a usable route or autonomous system, even when objects overlap.
	TrackRoots bool
	// Stoplist contains case-insensitive AS-SET names or ASNs to exclude during
	// expansion, matching bgpq3's EXCEPT clause.
	Stoplist []string
	// IncludeV4 enables IPv4 prefix collection and !gas route queries.
	// When both IncludeV4 and IncludeV6 are false, IPv4 is enabled by default.
	IncludeV4 bool
	// IncludeV6 enables IPv6 prefix collection and !6as route queries.
	IncludeV6 bool
	// ExpandPrefixes controls whether ROUTE-SETs (!i<rset>,1) and ASN route
	// queries (!gas / !6as) are issued to populate prefix trees. Set true for
	// prefix-list, extended ACL, and route-filter-list generation; false for
	// pure AS-path or AS-set generation.
	ExpandPrefixes bool
	// ValidateASNs queries registered routes (!gas or !6as) for each expanded
	// ASN and removes ASNs whose route lookups return no data ('C') or key not
	// found ('D'), matching bgpq3's -w flag.
	ValidateASNs bool
	// ASN32 indicates that the target router supports 32-bit ASNs (matching -3).
	// When false and ExpandPrefixes is false, 4-byte ASNs (> 65535) are mapped
	// to AS23456; when ExpandPrefixes is true, 4-byte ASNs are always kept and
	// queried directly, matching bgpq3 semantics.
	ASN32 bool
	// AllowAS23456 allows transition AS23456 (RFC 6793) to be accepted directly,
	// matching bgpq3's -2 flag.
	AllowAS23456 bool
	// AllowSpecialASNs allows private, documentation, and reserved ASNs
	// (RFC 5398/6996/7300) to be accepted, matching bgpq3's -p flag.
	AllowSpecialASNs bool
	// MaxLen drops prefixes with mask length strictly greater than MaxLen and
	// clamps RPSL prefix-range expansion to MaxLen, matching bgpq3's -m flag.
	// Zero disables the mask-length filter.
	MaxLen uint8
	// MaxDepth limits client-side AS-SET recursion depth (matching -L).
	// Zero means unlimited depth, using server-side !i<set>,1 when Stoplist is
	// empty.
	MaxDepth int
	// Sequential disables IRRd command pipelining (matching -T).
	Sequential bool
	// ParseOptions configures prefix parsing behavior for user and IRR inputs.
	ParseOptions radix.ParseOptions
	// MaxExpandedRangePrefixes caps the number of prefixes produced by any
	// single RPSL prefix-range expression. Zero uses
	// [radix.DefaultMaxExpandedPrefixes].
	MaxExpandedRangePrefixes int
	// MaxASNs caps the total number of distinct ASNs retained during expansion,
	// returning [ErrTooManyASNs] if exceeded. Zero disables the cap.
	MaxASNs int
	// UseAQuery enables IRRd 4's !a4/!a6 single-round-trip AS-SET prefix
	// expansion when supported by the server (matching bgpq4). Falls back
	// transparently to !i plus !gas/!6as when unsupported or when per-AS
	// expansion is required.
	UseAQuery bool
	// UseServerExclude enables IRRd 4.4's server-side !e set exclusion for
	// stoplists containing only set names when MaxDepth is zero. Falls back
	// transparently to client-side BFS if the server returns
	// [irrd.ErrExcludeUnsupported].
	UseServerExclude bool
	// RequireOrigins disables the !a4/!a6 fast shortcut so every AS-SET prefix
	// is fetched via per-AS !gas/!6as queries and recorded in [RawResult.Origins].
	RequireOrigins bool
	// ResolveUnknownOrigins queries IRRd via !r<prefix>,o for prefixes that have
	// no known origin ASN (such as static prefixes or route-set members) and
	// populates [RawResult.Origins] with any discovered origins.
	ResolveUnknownOrigins bool
}
