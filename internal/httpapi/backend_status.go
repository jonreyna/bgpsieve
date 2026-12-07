package httpapi

import (
	"maps"
	"sync"

	"github.com/jonreyna/bgpsieve/irrd"
)

// BackendStatus records the latest circuit-breaker state for each
// configured IRRd backend so GET /v1/status can report aggregate health without
// issuing active probes or leaking sensitive internals.
type BackendStatus struct {
	mu     sync.RWMutex
	states map[string]irrd.CircuitState
}

// NewBackendStatus initializes a [*BackendStatus] with all known
// backendNames starting in [irrd.CircuitClosed].
func NewBackendStatus(backendNames []string) *BackendStatus {

	states := make(map[string]irrd.CircuitState, len(backendNames))
	for _, name := range backendNames {
		states[name] = irrd.CircuitClosed
	}

	return &BackendStatus{states: states}
}

// SetState updates backend's recorded circuit state.
func (status *BackendStatus) SetState(backend string, state irrd.CircuitState) {

	if status == nil || backend == "" {
		return
	}

	status.mu.Lock()
	status.states[backend] = state
	status.mu.Unlock()
}

const backendStatusHealthy = "healthy"

// Snapshot returns a map of backend name to public status string
// ("healthy" for closed/half-open, "degraded_stale" for open).
func (status *BackendStatus) Snapshot() (string, map[string]string) {

	if status == nil {
		return backendStatusHealthy, map[string]string{}
	}

	status.mu.RLock()
	cp := maps.Clone(status.states)
	status.mu.RUnlock()

	overall := backendStatusHealthy
	backends := make(map[string]string, len(cp))
	for name, st := range cp {
		if st == irrd.CircuitOpen {
			backends[name] = "degraded_stale"
			overall = "degraded_stale"
		} else {
			backends[name] = backendStatusHealthy
		}
	}

	return overall, backends
}
