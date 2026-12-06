package bgpsieve

import "github.com/jonreyna/bgpsieve/format"

// Generation identifies the BGP policy object type to generate.
type Generation = format.Generation

const (
	// GenPrefixList renders prefix-lists or prefix-sets (-P, default).
	GenPrefixList = format.GenPrefixList
	// GenEACL renders extended ACLs (Cisco), route-filters (Juniper),
	// ip/ipv6-prefix-lists (Nokia/MD), or prefix-sets (OpenBGPD) (-E).
	GenEACL = format.GenEACL
	// GenRouteFilterList renders Juniper route-filter-lists (-z).
	GenRouteFilterList = format.GenRouteFilterList
	// GenASPath renders inbound AS-path access-lists or groups (-f).
	GenASPath = format.GenASPath
	// GenOASPath renders outbound AS-path access-lists or groups (-G).
	GenOASPath = format.GenOASPath
	// GenASSet renders AS-sets or Juniper as-list-groups (-t).
	GenASSet = format.GenASSet
	// GenASList renders Juniper origin as-list-groups (-H <num>, bgpq4).
	GenASList = format.GenASList
)
