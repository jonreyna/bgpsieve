package httpapi

// GenerateStatsDTO serializes expansion and cache telemetry in JSON responses.
type GenerateStatsDTO struct {
	// IPv4Prefixes is the emitted IPv4 prefix entry count.
	IPv4Prefixes int `json:"ipv4_prefixes"`
	// IPv6Prefixes is the emitted IPv6 prefix entry count.
	IPv6Prefixes int `json:"ipv6_prefixes"`
	// BogonsStripped is the count of bogon prefixes removed.
	BogonsStripped int `json:"bogons_stripped"`
	// SuggestedMaxPrefix is the recommended BGP session maximum-prefix ceiling.
	SuggestedMaxPrefix int `json:"suggested_max_prefix"`
	// ASNs is the total count of retained ASNs.
	ASNs int `json:"asns"`
	// IRRdQueries is the count of upstream IRRd wire commands issued.
	IRRdQueries int `json:"irrd_queries"`
	// IRRdDurationMs is the upstream IRRd duration in milliseconds.
	IRRdDurationMs int64 `json:"irrd_duration_ms"`
	// CacheHit reports whether the raw expansion was served from cache.
	CacheHit bool `json:"cache_hit"`
	// UnknownOriginPolicy reports how pruning handled prefixes without an origin.
	UnknownOriginPolicy string `json:"unknown_origin_policy,omitempty"`
	// RPKIValid is the count of prefixes validated as RPKI-Valid during pruning.
	RPKIValid int `json:"rpki_valid,omitempty"`
	// RPKINotFound is the count of prefixes classified as RPKI-NotFound during pruning.
	RPKINotFound int `json:"rpki_not_found,omitempty"`
	// RPKIDroppedInvalid is the count of prefixes dropped as RPKI-Invalid during pruning.
	RPKIDroppedInvalid int `json:"rpki_dropped_invalid,omitempty"`
}
