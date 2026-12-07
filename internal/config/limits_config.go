package config

// LimitsConfig configures per-IP rate limiting, request cardinality bounds, and
// upstream memory safeguards.
type LimitsConfig struct {
	// RateLimitRPMPerIP caps steady-state HTTP requests per minute per client IP.
	RateLimitRPMPerIP int `yaml:"rate_limit_rpm_per_ip"`
	// NoCacheLimitRPMPerIP caps Cache-Control: no-cache bypass requests per minute per IP.
	NoCacheLimitRPMPerIP int `yaml:"nocache_limit_rpm_per_ip"`
	// MaxTrackedClientIPs bounds the LRU table of per-IP token buckets.
	MaxTrackedClientIPs int `yaml:"max_tracked_client_ips"`
	// MaxObjectsPerRequest caps the combined count of objects and except entries per request.
	MaxObjectsPerRequest int `yaml:"max_objects_per_request"`
	// MaxASNsUnauth caps expanded ASNs for unauthenticated requests.
	MaxASNsUnauth int `yaml:"max_asns_unauth"`
	// MaxBatchUnauth caps items allowed in an unauthenticated batch request.
	MaxBatchUnauth int `yaml:"max_batch_unauth"`
	// MaxPrefixes caps the prefixes one request emits, and the prefixes a
	// batch's items emit together. A request's own max_prefixes may set a
	// lower cap but not a higher one. It bounds memory and JSON body size.
	MaxPrefixes int `yaml:"max_prefixes"`
	// MaxExpandedRangePrefixes caps RPSL prefix-range expansion cardinality.
	MaxExpandedRangePrefixes int `yaml:"max_expanded_range_prefixes"`
	// MaxIRRdPayloadBytes caps any single IRRd A<len> wire payload allocation.
	MaxIRRdPayloadBytes int `yaml:"max_irrd_payload_bytes"`
	// MaxConcurrentRequests caps simultaneous in-flight HTTP generation requests.
	MaxConcurrentRequests int `yaml:"max_concurrent_requests"`
}
