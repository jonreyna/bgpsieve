package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/jonreyna/bgpsieve/internal/obs"
)

// RPKIManagerOptions configures optional runtime collaborators for [RPKIManager].
type RPKIManagerOptions struct {
	// HTTPClient overrides the default HTTP client used for fetching rpki.vrps_url.
	HTTPClient *http.Client
	// Metrics optionally records RPKI VRP count, dataset age, and refresh counters.
	Metrics *obs.ServiceMetrics
	// Logger optionally records RPKI refresh lifecycle events.
	Logger *slog.Logger
	// Version is included in the outbound User-Agent header when fetching rpki.vrps_url.
	Version string
	// Now optionally replaces time.Now for deterministic freshness testing.
	Now func() time.Time
}
