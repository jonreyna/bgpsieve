package config

import "time"

// IRRd configures allowlisted upstream IRRd backends, connection pooling,
// and politeness guardrails.
type IRRd struct {
	// DefaultBackend names the backend key from Backends used when callers omit
	// an explicit backend parameter.
	DefaultBackend string `yaml:"default_backend"`
	// Identify sets the !n client identification banner sent on IRRd handshakes.
	Identify string `yaml:"identify"`
	// Backends maps logical allowlisted backend names to IRRd host:port targets.
	Backends map[string]string `yaml:"backends"`
	// UpstreamTimeout bounds a single detached upstream IRRd expansion.
	UpstreamTimeout time.Duration `yaml:"upstream_timeout"`
	// Pool configures TCP connection pooling parameters.
	Pool Pool `yaml:"pool"`
	// Polite configures outbound rate limiting, concurrency, and circuit breaking.
	Polite Polite `yaml:"polite"`
}
