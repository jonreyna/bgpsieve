package obs

import (
	"github.com/go-kit/kit/metrics"
	"github.com/go-kit/kit/metrics/discard"
	kitprometheus "github.com/go-kit/kit/metrics/prometheus"
	stdprometheus "github.com/prometheus/client_golang/prometheus"
)

// IRRdMetrics holds Go kit metric interfaces for upstream IRRd wire queries,
// connection pool health, politeness throttling, and circuit-breaker state.
type IRRdMetrics struct {
	// QueriesTotal counts upstream IRRd wire commands by backend, command, and reply_code.
	QueriesTotal metrics.Counter
	// QueryDuration observes IRRd batch latency in seconds by backend and command.
	QueryDuration metrics.Histogram
	// PoolConnections tracks active and idle pooled sockets by backend and state.
	PoolConnections metrics.Gauge
	// PoolEvictions counts evicted IRRd sockets by backend and reason (lru, ttl, error, max_idle).
	PoolEvictions metrics.Counter
	// PoliteThrottled counts outbound politeness delays or rejections by backend and reason.
	PoliteThrottled metrics.Counter
	// CircuitBreakerState reports per-backend circuit state (0=closed, 1=half-open, 2=open).
	CircuitBreakerState metrics.Gauge
}

const (
	metricsNamespace = "bgpsieve"
	labelBackend     = "backend"
	labelGeneration  = "generation"
	labelMethod      = "method"
	labelUnknown     = "unknown"
)

// IRRdMetricsPrometheus registers IRRd Prometheus collectors onto reg
// (an isolated custom registry).
func IRRdMetricsPrometheus(reg stdprometheus.Registerer) *IRRdMetrics {

	queriesTotal := stdprometheus.NewCounterVec(stdprometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "irrd_queries_total",
		Help:      "Total upstream IRRd commands by backend, command type, and reply code.",
	}, []string{labelBackend, "command", "reply_code"})

	queryDur := stdprometheus.NewHistogramVec(stdprometheus.HistogramOpts{
		Namespace: metricsNamespace,
		Name:      "irrd_query_duration_seconds",
		Help:      "Upstream IRRd batch round-trip duration in seconds.",
		Buckets:   []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 15, 30},
	}, []string{labelBackend, "command"})

	poolConns := stdprometheus.NewGaugeVec(stdprometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "irrd_pool_connections",
		Help:      "Pooled IRRd connections by backend and state.",
	}, []string{labelBackend, "state"})

	poolEvictions := stdprometheus.NewCounterVec(stdprometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "irrd_pool_evictions_total",
		Help:      "Evicted IRRd connections by backend and reason.",
	}, []string{labelBackend, "reason"})

	politeThrottled := stdprometheus.NewCounterVec(stdprometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "irrd_polite_throttled_total",
		Help:      "Outbound IRRd politeness throttling and circuit-open rejections.",
	}, []string{labelBackend, "reason"})

	cbState := stdprometheus.NewGaugeVec(stdprometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "irrd_circuit_breaker_state",
		Help:      "Upstream IRRd circuit breaker state (0=closed, 1=half-open, 2=open).",
	}, []string{labelBackend})

	reg.MustRegister(queriesTotal, queryDur, poolConns, poolEvictions, politeThrottled, cbState)

	return &IRRdMetrics{
		QueriesTotal:        kitprometheus.NewCounter(queriesTotal),
		QueryDuration:       kitprometheus.NewHistogram(queryDur),
		PoolConnections:     kitprometheus.NewGauge(poolConns),
		PoolEvictions:       kitprometheus.NewCounter(poolEvictions),
		PoliteThrottled:     kitprometheus.NewCounter(politeThrottled),
		CircuitBreakerState: kitprometheus.NewGauge(cbState),
	}
}

// IRRdMetricsDiscard returns a no-op [*IRRdMetrics] for tests.
func IRRdMetricsDiscard() *IRRdMetrics {

	return &IRRdMetrics{
		QueriesTotal:        discard.NewCounter(),
		QueryDuration:       discard.NewHistogram(),
		PoolConnections:     discard.NewGauge(),
		PoolEvictions:       discard.NewCounter(),
		PoliteThrottled:     discard.NewCounter(),
		CircuitBreakerState: discard.NewGauge(),
	}
}
