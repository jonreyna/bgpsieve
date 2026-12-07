package irrd

// CircuitState represents the 3-state circuit breaker lifecycle for an IRRd
// backend. Numeric values map 1:1 to bgpsieve_irrd_circuit_breaker_state
// (0 = closed, 1 = half-open, 2 = open).
type CircuitState int

const (
	// CircuitClosed indicates normal operation with requests flowing to IRRd.
	CircuitClosed CircuitState = iota
	// CircuitHalfOpen indicates that a single probe request is in flight after
	// cool-down to test whether the backend has recovered.
	CircuitHalfOpen
	// CircuitOpen indicates that the backend tripped its failure threshold and
	// outbound requests are fast-failed with [ErrCircuitOpen].
	CircuitOpen
)

const circuitStateClosed = "closed"

// String returns the canonical lowercase name of s.
func (state CircuitState) String() string {

	switch state {
	case CircuitClosed:
		return circuitStateClosed

	case CircuitHalfOpen:
		return "half_open"

	case CircuitOpen:
		return "open"

	default:
		return "unknown"
	}
}
