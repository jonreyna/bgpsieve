package config

import "time"

// CacheConfig configures raw-expansion TTL caching and stale-if-error retention.
type CacheConfig struct {
	// TTL sets the fresh lifetime of cached raw IRRd expansion results.
	TTL time.Duration `yaml:"ttl"`
	// StaleTTL sets the maximum age a cached entry may still be served as stale
	// when upstream IRRd is unreachable or circuit-broken.
	StaleTTL time.Duration `yaml:"stale_ttl"`
	// MaxEntries bounds the maximum number of cached raw expansions in memory.
	MaxEntries int `yaml:"max_entries"`
	// GCSBucket optionally names a Google Cloud Storage bucket for cold-start
	// snapshot persistence.
	GCSBucket string `yaml:"gcs_bucket"`
}
