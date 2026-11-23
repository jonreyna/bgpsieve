package config

import "time"

// PoliteConfig configures outbound public-IRRd politeness throttling and
// per-backend circuit breaking.
type PoliteConfig struct {
	// Enabled activates outbound rate limiting, concurrency caps, and circuit breaking.
	Enabled bool `yaml:"enabled"`
	// RequestsPerSecond caps sustained outbound IRRd batches per second per backend.
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	// Burst sets the token-bucket burst allowance per backend.
	Burst int `yaml:"burst"`
	// MaxConcurrentPerBackend caps simultaneous in-flight IRRd batches per backend.
	MaxConcurrentPerBackend int `yaml:"max_concurrent_per_backend"`
	// PipelineWindow caps in-flight pipelined commands per IRRd socket in polite mode.
	PipelineWindow int `yaml:"pipeline_window"`
	// CircuitFailureThreshold opens a backend circuit after this many consecutive failures.
	CircuitFailureThreshold int `yaml:"circuit_failure_threshold"`
	// CircuitOpenDuration sets how long an open circuit remains open before half-open probe.
	CircuitOpenDuration time.Duration `yaml:"circuit_open_duration"`
}
