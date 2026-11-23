package httpapi

import (
	"maps"
	"sync"

	"github.com/jonreyna/bgpsieve/irrd"
)

// BackendStatusTracker records the latest circuit-breaker state for each
// configured IRRd backend so GET /v1/status can report aggregate health without
// issuing active probes or leaking sensitive internals.
type BackendStatusTracker struct {
	mu     sync.RWMutex
	states map[string]irrd.CircuitState
}

// NewBackendStatusTracker initializes a [*BackendStatusTracker] with all known
// backendNames starting in [irrd.CircuitClosed].
func NewBackendStatusTracker(backendNames []string) *BackendStatusTracker {

	states := make(map[string]irrd.CircuitState, len(backendNames))
	for _, name := range backendNames {
		states[name] = irrd.CircuitClosed
	}

	return &BackendStatusTracker{states: states}
}

// SetState updates backend's recorded circuit state.
func (t *BackendStatusTracker) SetState(backend string, state irrd.CircuitState) {

	if t == nil || backend == "" {
		return
	}

	t.mu.Lock()
	t.states[backend] = state
	t.mu.Unlock()
}

// Snapshot returns a map of backend name to public status string
// ("healthy" for closed/half-open, "degraded_stale" for open).
func (t *BackendStatusTracker) Snapshot() (overall string, backends map[string]string) {

	if t == nil {
		return "healthy", map[string]string{}
	}

	t.mu.RLock()
	cp := maps.Clone(t.states)
	t.mu.RUnlock()

	overall = "healthy"
	backends = make(map[string]string, len(cp))
	for name, st := range cp {
		if st == irrd.CircuitOpen {
			backends[name] = "degraded_stale"
			overall = "degraded_stale"
		} else {
			backends[name] = "healthy"
		}
	}

	return overall, backends
}
