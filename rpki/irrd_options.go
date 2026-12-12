package rpki

import "net/netip"

// IRRdOptions selects the source and inputs for a covering-record lookup.
type IRRdOptions struct {
	// Backend names the registry backend for accounting.
	Backend string
	// Addr is the registry host and optional port.
	Addr string
	// Prefixes contains the routes to query. Duplicates are ignored.
	Prefixes []netip.Prefix
}
