package bgpsieve

import "github.com/jonreyna/bgpsieve/radix"

// ExpandRequest configures the IRR expansion stage ([Expander.Expand]).
type ExpandRequest struct {
	// Backend is the logical IRRd backend name for politeness isolation and telemetry.
	Backend string
	// Addr is the target IRRd server address ("host", "host:port", or "[::1]:port").
	Addr string
	// Sources is the ordered list of IRR database sources (e.g., RIPE, APNIC, RADB).
	Sources []string
	// Objects is the list of IRR objects (AS-SETs, ROUTE-SETs, SOURCE::OBJECT,
	// ASNs, CIDR prefixes, or RPSL prefix ranges) to expand.
	Objects []string
	// TrackRoots records separately whether each requested object supplied
	// a usable route or autonomous system, even when objects overlap.
	TrackRoots bool
	// Stoplist lists case-insensitive AS-SETs or ASNs to skip (EXCEPT).
	Stoplist []string
	// AddressFamily selects IPv4, IPv6, or Mixed expansion.
	AddressFamily AddressFamily
	// ExpandPrefixes enables ROUTE-SET and !gas/!6as prefix expansion.
	ExpandPrefixes bool
	// ValidateASNs retains only ASNs with registered routes (-w).
	ValidateASNs bool
	// ASN32 indicates the target router supports 32-bit ASNs (-3).
	ASN32 bool
	// AllowAS23456 accepts transition AS23456 (-2).
	AllowAS23456 bool
	// AllowSpecialASNs accepts private, documentation, and reserved ASNs (-p).
	AllowSpecialASNs bool
	// MaxLen drops prefixes longer than MaxLen (-m). Zero disables filtering.
	MaxLen uint8
	// MaxDepth limits client-side AS-SET recursion depth (-L). Zero is unlimited.
	MaxDepth int
	// Sequential disables IRRd pipelining (-T).
	Sequential bool
	// ParseOptions controls prefix parsing compatibility.
	ParseOptions radix.ParseOptions
	// MaxExpandedRangePrefixes caps single RPSL prefix-range expansion size.
	MaxExpandedRangePrefixes int
	// MaxASNs caps the number of distinct ASNs collected before route queries.
	MaxASNs int
	// UseAQuery enables IRRd 4's !a4/!a6 fast prefix expansion when supported.
	UseAQuery bool
	// UseServerExclude enables IRRd 4.4's server-side !e set exclusion when supported.
	UseServerExclude bool
	// RequireOrigins forces per-AS route queries instead of IRRd !a shortcuts so
	// every expanded prefix keeps its originating ASN(s) in [RawResult.Origins].
	RequireOrigins bool
	// ResolveUnknownOrigins queries IRRd via !r<prefix>,o for static or
	// route-set prefixes whose origin ASNs are otherwise unknown.
	ResolveUnknownOrigins bool
}
