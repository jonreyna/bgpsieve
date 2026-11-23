package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/pprof"
	"slices"
	"strings"
	"sync"

	"github.com/go-kit/kit/endpoint"
	"github.com/go-kit/kit/ratelimit"
	kithttp "github.com/go-kit/kit/transport/http"
	stdprometheus "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/obs"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/radix"
)

const (
	attributionLine      = "Based on bgpq3 by Alexandre Snarskii <snar@snar.spb.ru> (2007-2026)"
	statusWarmupMinCount = 10
)

var bufioWriterPool = sync.Pool{
	New: func() any { return bufio.NewWriterSize(io.Discard, 32*1024) },
}

// NewHandler wires the complete Go kit HTTP transport, middleware chains,
// operational endpoints, and outer otelhttp + optional CORS middleware.
func NewHandler(deps *ServerDeps) http.Handler {

	if deps.Registry == nil {
		deps.Registry = format.DefaultRegistry()
	}

	if deps.Transformer == nil {
		deps.Transformer = bgpsieve.DefaultTransformer()
	}

	if deps.Renderer == nil {
		deps.Renderer = bgpsieve.NewRenderer(deps.Registry)
	}

	ipExtractor := NewClientIPExtractor(
		deps.Config.Server.TrustedProxies.Header,
		deps.Config.Server.TrustedProxies.CIDRs,
	)

	serverOpts := []kithttp.ServerOption{
		kithttp.ServerBefore(ipExtractor.ContextBefore),
		kithttp.ServerErrorHandler(obs.SlogErrorHandler{Logger: deps.Logger}),
		kithttp.ServerErrorEncoder(encodeProblemJSON),
	}

	buildEP := func(name string) endpoint.Endpoint {
		return endpoint.Chain(
			MiddlewareEndpointTrace(deps.Tracer, name),
			MiddlewareEndpointRateLimit(deps.Limiter),
			MiddlewareEndpointConcurrency(deps.Config.Limits.MaxConcurrentRequests),
			MiddlewareEndpointMetrics(deps.Metrics, name),
			MiddlewareEndpointLog(deps.Logger, name),
		)(makeGenerateEndpoint(deps.Expander, deps.Transformer))
	}

	encoder := encodeStreamingGenerateResponse(deps.Renderer, deps.Logger)

	mux := http.NewServeMux()
	mux.Handle("POST /v1/generate", kithttp.NewServer(buildEP("generate"), decodeGenerateRequest(deps), encoder, serverOpts...))
	mux.Handle("GET /v1/prefix-lists/{vendor}/{object}", kithttp.NewServer(buildEP("prefix_lists"), decodeConvenienceRequest(deps, bgpsieve.GenPrefixList), encoder, serverOpts...))
	mux.Handle("GET /v1/as-paths/{vendor}/{object}", kithttp.NewServer(buildEP("as_paths"), decodeConvenienceRequest(deps, bgpsieve.GenASPath), encoder, serverOpts...))
	mux.Handle("GET /v1/as-sets/{vendor}/{object}", kithttp.NewServer(buildEP("as_sets"), decodeConvenienceRequest(deps, bgpsieve.GenASSet), encoder, serverOpts...))

	mux.HandleFunc("GET /v1/info", makeInfoHandler(deps))
	mux.HandleFunc("GET /v1/status", makeStatusHandler(deps))
	mux.HandleFunc("GET /v1/cache/stats", makeCacheStatsHandler(deps))
	mux.HandleFunc("DELETE /v1/cache", makeCacheInvalidateHandler(deps))
	mux.HandleFunc("PUT /admin/log-level", makeAdminLogLevelHandler(deps.Config.Security.AdminToken, deps.LevelVar, deps.Logger))
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.HandleFunc("GET /readyz", makeReadyzHandler(deps))

	var handler http.Handler = mux
	handler = corsMiddleware(deps.Config.Server.CORSAllowedOrigins, handler)
	return otelhttp.NewHandler(handler, "bgpsieved.http")
}

// NewAdminMetricsHandler builds the HTTP handler for the optional internal
// --metrics-listen bind, exposing /metrics, PUT /admin/log-level, and opt-in
// /debug/pprof/* handlers.
func NewAdminMetricsHandler(reg *stdprometheus.Registry, levelVar *slog.LevelVar, enablePprof bool, logger *slog.Logger) http.Handler {

	mux := http.NewServeMux()
	if reg != nil {
		mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	}

	mux.HandleFunc("PUT /admin/log-level", makeInternalLogLevelHandler(levelVar, logger))

	if enablePprof {
		mux.HandleFunc("GET /debug/pprof/", pprof.Index)
		mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	}

	return mux
}

func encodeStreamingGenerateResponse(rend bgpsieve.Renderer, logger *slog.Logger) kithttp.EncodeResponseFunc {

	return func(ctx context.Context, w http.ResponseWriter, response any) error {
		resp, ok := response.(*endpointGenerateResponse)
		if !ok || resp == nil {
			return errors.New("unexpected response type")
		}

		span := trace.SpanFromContext(ctx)
		w.Header().Set("ETag", resp.etag)
		w.Header().Set("X-Cache", resp.cacheStatus.HeaderValue())
		if resp.cacheStatus == CacheStatusStale {
			w.Header().Set("Warning", `110 - "Response is Stale"`)
		}

		if resp.notModified {
			span.AddEvent("http.etag_not_modified")
			w.WriteHeader(http.StatusNotModified)
			return nil
		}

		fmtOpts := resp.request.FormatOptions()
		vendor := resolvedVendor(&resp.request)

		if prefersPlainText(resp.accept) {
			return streamPlainText(ctx, w, rend, resp.result, vendor, fmtOpts, logger, span)
		}

		var buf bytes.Buffer
		if err := rend.Render(ctx, &buf, resp.result, vendor, fmtOpts); err != nil {
			return err
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return json.NewEncoder(w).Encode(toGenerateEnvelope(resp, buf.String()))
	}
}

func streamPlainText(
	ctx context.Context,
	w http.ResponseWriter,
	rend bgpsieve.Renderer,
	res *bgpsieve.Result,
	vendor bgpsieve.Vendor,
	opts *format.Options,
	logger *slog.Logger,
	span trace.Span,
) error {

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	bw, ok := bufioWriterPool.Get().(*bufio.Writer)
	if !ok || bw == nil {
		bw = bufio.NewWriterSize(w, 32*1024)
	} else {
		bw.Reset(w)
	}

	defer func() {
		bw.Reset(io.Discard)
		bufioWriterPool.Put(bw)
	}()

	if err := rend.Render(ctx, bw, res, vendor, opts); err != nil {
		if logger != nil {
			logger.ErrorContext(ctx, "stream render failed", slog.Any("error", err))
		}

		return err
	}

	buffered := bw.Buffered()
	if err := bw.Flush(); err != nil {
		return err
	}

	span.AddEvent("http.stream.flushed", trace.WithAttributes(attribute.Int("http.bytes_flushed", buffered)))
	return nil
}

func encodeProblemJSON(_ context.Context, err error, w http.ResponseWriter) {

	var valErr *bgpsieve.ValidationError
	switch {
	case errors.As(err, &valErr) || errors.Is(err, expander.ErrInvalidObject):
		writeProblem(w, http.StatusBadRequest, "validation_error", err.Error())

	case errors.Is(err, ErrAdminDisabled):
		writeProblem(w, http.StatusNotFound, "not_found", "administrative endpoint is disabled")

	case errors.Is(err, ErrUnauthorized):
		w.Header().Set("WWW-Authenticate", `Bearer realm="bgpsieved"`)
		writeProblem(w, http.StatusUnauthorized, "unauthorized", "valid admin bearer token required")

	case errors.Is(err, ratelimit.ErrLimited) || errors.Is(err, ErrTooManyConcurrent):
		w.Header().Set("Retry-After", "1")
		writeProblem(w, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")

	case errors.Is(err, ErrLimitExceeded) ||
		errors.Is(err, bgpsieve.ErrPrefixLimitExceeded) ||
		errors.Is(err, radix.ErrRangeTooLarge) ||
		errors.Is(err, expander.ErrTooManyASNs):
		writeProblem(w, http.StatusUnprocessableEntity, "limit_exceeded", err.Error())

	case errors.Is(err, context.DeadlineExceeded):
		writeProblem(w, http.StatusGatewayTimeout, "upstream_timeout", "upstream IRRd request timed out")

	case errors.Is(err, irrd.ErrCircuitOpen):
		writeProblem(w, http.StatusServiceUnavailable, "upstream_unavailable", "upstream IRRd circuit breaker is open")

	default:
		writeProblem(w, http.StatusBadGateway, "upstream_error", "upstream IRRd request failed")
	}
}

func writeProblem(w http.ResponseWriter, status int, problemType, detail string) {

	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(map[string]any{
		"type":   "https://bgpsieve.dev/problems/" + problemType,
		"title":  http.StatusText(status),
		"status": status,
		"detail": detail,
	}); err != nil {
		return
	}
}

func makeInfoHandler(deps *ServerDeps) http.HandlerFunc {

	type vendorInfo struct {
		Name            string   `json:"name"`
		Generations     []string `json:"generations"`
		SupportsMixedAF bool     `json:"supports_mixed_af"`
	}

	return func(w http.ResponseWriter, _ *http.Request) {
		specs := deps.Registry.List()
		vendors := make([]vendorInfo, 0, len(specs))
		for _, spec := range specs {
			gens := make([]string, len(spec.SupportedGenerations))
			for i, g := range spec.SupportedGenerations {
				gens[i] = string(g)
			}

			vendors = append(vendors, vendorInfo{
				Name:            string(spec.Vendor),
				Generations:     gens,
				SupportsMixedAF: spec.SupportsMixedAF,
			})
		}

		backends := make([]string, 0, len(deps.Config.IRRd.Backends))
		for name := range deps.Config.IRRd.Backends {
			backends = append(backends, name)
		}

		slices.Sort(backends)

		writeJSON(w, http.StatusOK, map[string]any{
			"service":         "bgpsieved",
			"version":         deps.Version,
			"license":         "BSD-2-Clause",
			"attribution":     attributionLine,
			"default_backend": deps.Config.IRRd.DefaultBackend,
			"backends":        backends,
			"vendors":         vendors,
			"limits": map[string]any{
				"max_objects_per_request": deps.Config.Limits.MaxObjectsPerRequest,
				"max_asns_unauth":         deps.Config.Limits.MaxASNsUnauth,
				"rate_limit_rpm_per_ip":   deps.Config.Limits.RateLimitRPMPerIP,
			},
		})
	}
}

func makeStatusHandler(deps *ServerDeps) http.HandlerFunc {

	return func(w http.ResponseWriter, _ *http.Request) {
		overall, backendStates := deps.BackendStatus.Snapshot()

		var stats CacheStats
		if sp, ok := deps.Cache.(CacheStatsProvider); ok {
			stats = sp.Stats()
		}

		totalLookups := stats.Hits + stats.Misses + stats.StaleServed
		cacheState := "warming_up"
		hitRate := 0.0
		if totalLookups >= statusWarmupMinCount {
			cacheState = "active"
			hitRate = float64(stats.Hits) / float64(totalLookups)
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"status":             overall,
			"public_polite_mode": deps.Config.IRRd.Polite.Enabled,
			"backends":           backendStates,
			"cache": map[string]any{
				"state":       cacheState,
				"hit_rate":    hitRate,
				"entries":     stats.Entries,
				"ttl_seconds": int64(deps.Config.Cache.TTL.Seconds()),
			},
			"limits": map[string]any{
				"max_objects_per_request": deps.Config.Limits.MaxObjectsPerRequest,
				"max_asns_unauth":         deps.Config.Limits.MaxASNsUnauth,
				"rate_limit_rpm_per_ip":   deps.Config.Limits.RateLimitRPMPerIP,
			},
		})
	}
}

func makeCacheStatsHandler(deps *ServerDeps) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		if err := checkAdminAuth(r, deps.Config.Security.AdminToken); err != nil {
			encodeProblemJSON(r.Context(), err, w)
			return
		}

		var stats CacheStats
		if sp, ok := deps.Cache.(CacheStatsProvider); ok {
			stats = sp.Stats()
		}

		writeJSON(w, http.StatusOK, stats)
	}
}

func makeCacheInvalidateHandler(deps *ServerDeps) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		if err := checkAdminAuth(r, deps.Config.Security.AdminToken); err != nil {
			encodeProblemJSON(r.Context(), err, w)
			return
		}

		removed := 0
		if inv, ok := deps.Cache.(CacheInvalidator); ok {
			filter := CacheFilter{
				Backend: r.URL.Query().Get("backend"),
				Object:  r.URL.Query().Get("object"),
			}

			removed = inv.Invalidate(r.Context(), filter)
		}

		if deps.Logger != nil {
			deps.Logger.InfoContext(r.Context(), "cache invalidated",
				slog.Int("removed_entries", removed),
				slog.String("backend", r.URL.Query().Get("backend")),
			)
		}

		w.WriteHeader(http.StatusNoContent)
	}
}

func makeAdminLogLevelHandler(adminToken string, levelVar *slog.LevelVar, logger *slog.Logger) http.HandlerFunc {

	inner := makeInternalLogLevelHandler(levelVar, logger)
	return func(w http.ResponseWriter, r *http.Request) {
		if err := checkAdminAuth(r, adminToken); err != nil {
			encodeProblemJSON(r.Context(), err, w)
			return
		}

		inner(w, r)
	}
}

func makeInternalLogLevelHandler(levelVar *slog.LevelVar, logger *slog.Logger) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		if levelVar == nil {
			writeProblem(w, http.StatusNotImplemented, "not_implemented", "dynamic log level is unavailable")
			return
		}

		var payload struct {
			Level string `json:"level"`
		}

		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&payload); err != nil {
			writeProblem(w, http.StatusBadRequest, "validation_error", "invalid JSON payload")
			return
		}

		lvl, err := obs.ParseLogLevel(payload.Level)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "validation_error", err.Error())
			return
		}

		levelVar.Set(lvl)
		if logger != nil {
			logger.InfoContext(r.Context(), "log level updated", slog.String("level", strings.ToLower(lvl.String())))
		}

		writeJSON(w, http.StatusOK, map[string]string{"level": strings.ToLower(lvl.String())})
	}
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func makeReadyzHandler(deps *ServerDeps) http.HandlerFunc {

	return func(w http.ResponseWriter, _ *http.Request) {
		if deps.Ready != nil && !deps.Ready.Load() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "draining"})
			return
		}

		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return
	}
}
