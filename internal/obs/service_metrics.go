package obs

import (
	"github.com/go-kit/kit/metrics"
	"github.com/go-kit/kit/metrics/discard"
	kitprometheus "github.com/go-kit/kit/metrics/prometheus"
	stdprometheus "github.com/prometheus/client_golang/prometheus"
)

// ServiceMetrics holds Go kit metric interfaces for endpoint RED metrics and
// domain-specific expansion telemetry.
type ServiceMetrics struct {
	// RequestsTotal counts completed HTTP/endpoint invocations by method, vendor, generation, and status.
	RequestsTotal metrics.Counter
	// RequestDuration observes end-to-end endpoint latency in seconds by method, vendor, and generation.
	RequestDuration metrics.Histogram
	// InFlight tracks concurrent executing requests by method.
	InFlight metrics.Gauge
	// CacheLookups counts raw-expansion cache outcomes by result (hit, miss, coalesced, stale).
	CacheLookups metrics.Counter
	// PrefixesCount observes expanded prefix counts per request by family (ipv4, ipv6).
	PrefixesCount metrics.Histogram
	// ASNsCount observes expanded ASN counts per request by generation mode.
	ASNsCount metrics.Histogram
	// RPKIVRPs tracks the active VRP count loaded in the server RPKI table.
	RPKIVRPs metrics.Gauge
	// RPKIAgeSeconds tracks the age of the active VRP dataset in seconds.
	RPKIAgeSeconds metrics.Gauge
	// RPKIRefreshTotal counts RPKI VRP reload attempts by result (ok, error).
	RPKIRefreshTotal metrics.Counter
}

// ServiceMetricsPrometheus registers service Prometheus collectors onto reg
// (an isolated custom registry, avoiding global default registry mutation).
func ServiceMetricsPrometheus(reg stdprometheus.Registerer) *ServiceMetrics {

	reqTotal := stdprometheus.NewCounterVec(stdprometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "requests_total",
		Help:      "Total bgpsieve service invocations by method, vendor, generation, and status.",
	}, []string{labelMethod, "vendor", labelGeneration, "status"})

	reqDur := stdprometheus.NewHistogramVec(stdprometheus.HistogramOpts{
		Namespace: metricsNamespace,
		Name:      "request_duration_seconds",
		Help:      "Duration of bgpsieve service calls in seconds.",
		Buckets:   []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 15, 30},
	}, []string{labelMethod, "vendor", labelGeneration})

	inFlight := stdprometheus.NewGaugeVec(stdprometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "requests_in_flight",
		Help:      "Number of in-flight bgpsieve service requests.",
	}, []string{labelMethod})

	cacheLookups := stdprometheus.NewCounterVec(stdprometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "cache_lookups_total",
		Help:      "Total raw-expansion cache lookups by result.",
	}, []string{"result"})

	prefixes := stdprometheus.NewHistogramVec(stdprometheus.HistogramOpts{
		Namespace: metricsNamespace,
		Name:      "expansion_prefixes",
		Help:      "Number of prefixes expanded per request.",
		Buckets:   []float64{0, 1, 10, 100, 1_000, 10_000, 50_000, 250_000},
	}, []string{"family"})

	asns := stdprometheus.NewHistogramVec(stdprometheus.HistogramOpts{
		Namespace: metricsNamespace,
		Name:      "expansion_asns",
		Help:      "Number of ASNs expanded per request.",
		Buckets:   []float64{0, 1, 10, 100, 1_000, 5_000, 15_000, 50_000},
	}, []string{labelGeneration})

	rpkiVRPs := stdprometheus.NewGaugeVec(stdprometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "rpki_vrps",
		Help:      "Number of active RPKI VRPs loaded in the validation table.",
	}, nil)

	rpkiAge := stdprometheus.NewGaugeVec(stdprometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "rpki_age_seconds",
		Help:      "Age of the active RPKI VRP dataset in seconds.",
	}, nil)

	rpkiRefresh := stdprometheus.NewCounterVec(stdprometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "rpki_refresh_total",
		Help:      "Total RPKI VRP refresh attempts by result.",
	}, []string{"result"})

	reg.MustRegister(reqTotal, reqDur, inFlight, cacheLookups, prefixes, asns, rpkiVRPs, rpkiAge, rpkiRefresh)

	return &ServiceMetrics{
		RequestsTotal:    kitprometheus.NewCounter(reqTotal),
		RequestDuration:  kitprometheus.NewHistogram(reqDur),
		InFlight:         kitprometheus.NewGauge(inFlight),
		CacheLookups:     kitprometheus.NewCounter(cacheLookups),
		PrefixesCount:    kitprometheus.NewHistogram(prefixes),
		ASNsCount:        kitprometheus.NewHistogram(asns),
		RPKIVRPs:         kitprometheus.NewGauge(rpkiVRPs),
		RPKIAgeSeconds:   kitprometheus.NewGauge(rpkiAge),
		RPKIRefreshTotal: kitprometheus.NewCounter(rpkiRefresh),
	}
}

// ServiceMetricsDiscard returns a no-op [*ServiceMetrics] backed by
// go-kit/kit/metrics/discard for unit tests and uninstrumented callers.
func ServiceMetricsDiscard() *ServiceMetrics {

	return &ServiceMetrics{
		RequestsTotal:    discard.NewCounter(),
		RequestDuration:  discard.NewHistogram(),
		InFlight:         discard.NewGauge(),
		CacheLookups:     discard.NewCounter(),
		PrefixesCount:    discard.NewHistogram(),
		ASNsCount:        discard.NewHistogram(),
		RPKIVRPs:         discard.NewGauge(),
		RPKIAgeSeconds:   discard.NewGauge(),
		RPKIRefreshTotal: discard.NewCounter(),
	}
}
