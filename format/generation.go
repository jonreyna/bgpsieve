package format

// Generation identifies the BGP policy object type to render.
type Generation string

const (
	// GenPrefixList renders prefix-lists / prefix-sets (-P, default).
	GenPrefixList Generation = "prefix-list"
	// GenEACL renders extended ACLs (Cisco), route-filters (Juniper),
	// ip/ipv6-prefix-lists (Nokia/MD), or prefix-sets (OpenBGPD) (-E).
	GenEACL Generation = "eacl"
	// GenRouteFilterList renders Juniper route-filter-lists (-z).
	GenRouteFilterList Generation = "route-filter-list"
	// GenASPath renders inbound AS-path access-lists / groups (-f).
	GenASPath Generation = "as-path"
	// GenOASPath renders outbound AS-path access-lists / groups (-G).
	GenOASPath Generation = "oas-path"
	// GenASSet renders AS-sets or Juniper as-list-groups (-t).
	GenASSet Generation = "as-set"
	// GenASList renders Juniper origin as-list-groups (-H <num>, bgpq4).
	GenASList Generation = "as-list"
)

// IsPrefixMode reports whether g renders prefix trees rather than ASN sets.
func (generation Generation) IsPrefixMode() bool {
	return generation == GenPrefixList || generation == GenEACL || generation == GenRouteFilterList
}

// IsASNMode reports whether g renders ASN sets (AS-path, AS-set, or AS-list output).
func (generation Generation) IsASNMode() bool {
	return generation == GenASPath || generation == GenOASPath || generation == GenASSet || generation == GenASList
}
