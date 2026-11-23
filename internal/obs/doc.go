// Package obs provides non-overlapping observability primitives and Go kit
// middlewares for cmd/bgpsieved: trace-correlated log/slog handlers, custom-registry
// Prometheus metrics wrapped via github.com/go-kit/kit/metrics, and native
// OpenTelemetry tracing with structured span events.
//
// Telemetry ownership is strictly partitioned across layers so logs and metrics
// never duplicate: HTTP endpoints own the canonical wide Info log and RED metrics,
// stage middlewares emit Debug logs and domain histograms, and IRRd middlewares
// track wire queries, pool health, and politeness throttling.
//
// Derived from bgpq3 by Alexandre Snarskii (snar@snar.spb.ru, 2007-2026).
package obs
