package config

import "time"

// PoolConfig configures IRRd connection pooling limits and socket lifetimes.
type PoolConfig struct {
	// MaxIdlePerKey bounds idle connections retained per (backend, sources) bucket.
	MaxIdlePerKey int `yaml:"max_idle_per_key"`
	// MaxTotalConns caps total active plus idle IRRd connections across all buckets.
	MaxTotalConns int `yaml:"max_total_conns"`
	// DialTimeout bounds TCP dial and IRRd handshake duration.
	DialTimeout time.Duration `yaml:"dial_timeout"`
	// MaxConnLifetime bounds the maximum age of any pooled IRRd socket.
	MaxConnLifetime time.Duration `yaml:"max_conn_lifetime"`
}
