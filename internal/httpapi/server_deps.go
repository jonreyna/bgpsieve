package httpapi

import (
	"log/slog"
	"net/http"
	"sync/atomic"

	"go.opentelemetry.io/otel/trace"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/obs"
)

// ServerDeps groups all injected dependencies required to wire [NewHandler].
type ServerDeps struct {
	// Config holds the validated service configuration.
	Config *config.Config
	// Version is the build version string reported by GET /v1/info.
	Version string
	// Registry holds all built-in and startup-loaded vendor formatters.
	Registry *format.Registry
	// Expander executes IRR expansion (typically wrapped with cache, OTel, metrics, and debug log).
	Expander bgpsieve.Expander
	// Transformer clones and transforms raw results (typically wrapped with OTel).
	Transformer bgpsieve.Transformer
	// Renderer streams transformed results into vendor syntax (typically wrapped with OTel).
	Renderer bgpsieve.Renderer
	// Cache is the underlying raw-expansion cache (queried for /v1/status, /v1/cache/stats, DELETE /v1/cache).
	Cache RawCache
	// Limiter enforces per-IP bounded LRU rate limits.
	Limiter *PerIPLimiter
	// BackendStatus tracks per-backend circuit-breaker states for /v1/status.
	BackendStatus *BackendStatusTracker
	// RPKIManager optionally supplies the server-managed VRP table for pruning and /v1/rpki.
	RPKIManager *RPKIManager
	// Metrics holds Go kit ServiceMetrics for endpoint RED counters/histograms.
	Metrics *obs.ServiceMetrics
	// Tracer creates OTel endpoint spans.
	Tracer trace.Tracer
	// Logger emits the canonical wide Info request log and transport error logs.
	Logger *slog.Logger
	// LevelVar optionally enables dynamic log-level updates on PUT /admin/log-level.
	LevelVar *slog.LevelVar
	// Ready controls GET /readyz (returns 503 when false during graceful shutdown).
	Ready *atomic.Bool
	// UIHandler optionally mounts embedded Web UI and /docs routes when non-nil.
	UIHandler http.Handler
}
