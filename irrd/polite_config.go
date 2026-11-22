package irrd

import (
	"context"
	"time"
)

// PoliteConfig tunes per-backend outbound politeness toward shared public IRRd
// servers (rate limiting, concurrency caps, and a 3-state circuit breaker).
type PoliteConfig struct {
	// RequestsPerSecond limits outbound batch query operations per second per
	// backend. Values <= 0 disable rate limiting.
	RequestsPerSecond float64
	// Burst sets the token-bucket burst size per backend (defaults to 1 when <= 0).
	Burst int
	// MaxConcurrent bounds simultaneous in-flight QueryBatch sessions per backend
	// (defaults to 1 when <= 0).
	MaxConcurrent int
	// FailureThreshold sets the number of consecutive upstream failures that
	// trip the per-backend circuit breaker to [CircuitOpen]. Values <= 0 disable
	// the circuit breaker.
	FailureThreshold int
	// OpenDuration sets the cool-down duration before transitioning from
	// [CircuitOpen] to a single-probe [CircuitHalfOpen].
	OpenDuration time.Duration
	// OnThrottle is an optional callback invoked whenever the outbound token
	// bucket delays a request (wired by internal/obs to Prometheus & OTel).
	OnThrottle func(ctx context.Context, backend string, wait time.Duration)
	// OnCircuitState is an optional callback invoked on every circuit-breaker
	// state transition (wired by internal/obs to Prometheus & status endpoints).
	OnCircuitState func(ctx context.Context, backend string, state CircuitState)
}
