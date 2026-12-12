package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-kit/kit/endpoint"
	"github.com/go-kit/kit/ratelimit"
	kithttp "github.com/go-kit/kit/transport/http"
	stdprometheus "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/expand"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/obs"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/rpki"
)

const (
	attributionLine      = "Based on bgpq3 by Alexandre Snarskii <snar@snar.spb.ru> (2007-2026)"
	statusWarmupMinCount = 10
)

var bufioWriterPool = sync.Pool{ //nolint:gochecknoglobals // shared bufio.Writer pool across streaming requests
	New: func() any { return bufio.NewWriterSize(io.Discard, streamBufSize) },
}

func applyServerDefaults(deps *ServerDeps) {

	if deps.Registry == nil {
		deps.Registry = format.DefaultRegistry()
	}

	if deps.Transformer == nil {
		deps.Transformer = bgpsieve.DefaultTransformer()
	}

	if deps.Renderer == nil {
		deps.Renderer = bgpsieve.NewRenderer(deps.Registry)
	}
}

// NewHandler wires the complete Go kit HTTP transport, middleware chains,
// operational endpoints, and outer otelhttp + optional CORS middleware.
func NewHandler(deps *ServerDeps) http.Handler {

	applyServerDefaults(deps)

	ipExtractor := NewClientIPPolicy(
		deps.Config.Server.TrustedProxies.Header,
		deps.Config.Server.TrustedProxies.CIDRs,
	)

	serverOpts := []kithttp.ServerOption{
		kithttp.ServerBefore(ipExtractor.ContextBefore),
		kithttp.ServerErrorEncoder(encodeProblemJSON),
	}

	var sharedSem chan struct{}
	if deps.Config.Limits.MaxConcurrentRequests > 0 {
		sharedSem = make(chan struct{}, deps.Config.Limits.MaxConcurrentRequests)
	}

	buildEP := func(name string) endpoint.Endpoint {

		return endpoint.Chain(
			EndpointMiddlewareTrace(deps.Tracer, name),
			MiddlewareEndpointRateLimit(deps.Limiter),
		)(makeGenerateEndpoint(deps.Expander, deps.Transformer))
	}

	encoder := encodeStreamingGenerateResponse(deps.Renderer)
	mountGen := func(name string, dec kithttp.DecodeRequestFunc) http.Handler {
		srv := kithttp.NewServer(buildEP(name), dec, encoder, serverOpts...)
		return wrapGenerateTransport(name, sharedSem, ipExtractor, deps.Limiter,
			deps.Metrics, deps.Logger, deps.Config.Server.WriteTimeout, srv)
	}

	batchEP := endpoint.Chain(
		EndpointMiddlewareTrace(deps.Tracer, "generate_batch"),
		MiddlewareEndpointRateLimit(deps.Limiter),
	)(makeBatchEndpoint(deps.Expander, deps.Transformer, deps.Renderer, deps.Config.Limits.MaxPrefixes))

	batchSrv := kithttp.NewServer(batchEP, decodeBatchRequest(deps), encodeBatchResponse, serverOpts...)

	mux := http.NewServeMux()
	mux.Handle("POST /v1/generate", mountGen("generate", decodeGenerateRequest(deps)))
	mux.Handle("POST /v1/generate/batch", wrapGenerateTransport(
		"generate_batch", sharedSem, ipExtractor, deps.Limiter,
		deps.Metrics, deps.Logger, deps.Config.Server.WriteTimeout, batchSrv,
	))
	mux.Handle(
		"GET /v1/prefix-lists/{vendor}/{object}",
		mountGen("prefix_lists", decodeConvenienceRequest(deps, bgpsieve.GenPrefixList)),
	)
	mux.Handle(
		"GET /v1/as-paths/{vendor}/{object}",
		mountGen("as_paths", decodeConvenienceRequest(deps, bgpsieve.GenASPath)),
	)
	mux.Handle("GET /v1/as-sets/{vendor}/{object}", mountGen("as_sets", decodeConvenienceRequest(deps, bgpsieve.GenASSet)))

	mux.HandleFunc("GET /v1/info", makeInfoHandler(deps))
	mux.HandleFunc("GET /v1/status", makeStatusHandler(deps))
	mux.HandleFunc("GET /v1/rpki", makeRPKIHandler(deps))
	mux.Handle("GET /v1/cache/stats", wrapAdminRateLimit(ipExtractor, deps.Limiter, makeCacheStatsHandler(deps)))
	mux.Handle("DELETE /v1/cache", wrapAdminRateLimit(ipExtractor, deps.Limiter, makeCacheInvalidateHandler(deps)))
	mux.Handle("PUT /admin/log-level", wrapAdminRateLimit(
		ipExtractor, deps.Limiter,
		makeAdminLogLevelHandler(deps.Config.Security.AdminToken, deps.LevelVar, deps.Logger),
	))
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.HandleFunc("GET /readyz", makeReadyzHandler(deps))
	mux.HandleFunc("GET /robots.txt", handleRobotsTxt)

	if deps.UIHandler != nil {
		mux.Handle("/", deps.UIHandler)
	}

	var handler http.Handler = mux
	handler = corsMiddleware(deps.Config.Server.CORSAllowedOrigins, handler)
	handler = hstsMiddleware(deps.Config.Server.HSTSMaxAge, handler)
	return otelhttp.NewHandler(handler, "bgpsieved.http")
}

// NewAdminMetricsHandler builds the HTTP handler for the optional internal
// --metrics-listen bind, exposing /metrics, PUT /admin/log-level, and opt-in
// /debug/pprof/* handlers.
func NewAdminMetricsHandler(
	reg *stdprometheus.Registry,
	levelVar *slog.LevelVar,
	enablePprof bool,
	adminToken string,
	logger *slog.Logger,
) http.Handler {

	mux := http.NewServeMux()
	if reg != nil {
		mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	}

	admin := http.NewServeMux()
	admin.HandleFunc("PUT /admin/log-level", makeInternalLogLevelHandler(levelVar, logger))

	if enablePprof {
		admin.HandleFunc("GET /debug/pprof/", pprof.Index)
		admin.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
		admin.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
		admin.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
		admin.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	}

	mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {

		if err := checkAdminAuth(request, adminToken); err != nil {
			encodeProblemJSON(request.Context(), err, writer)
			return
		}

		admin.ServeHTTP(writer, request)
	})
	return mux
}

const privateNoStore = "private, no-store"

func setCacheResponseHeaders(writer http.ResponseWriter, etag string, status CacheStatus, publicCacheable bool) {

	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Add("Vary", "Accept")
	writer.Header().Add("Vary", "Authorization")
	if !publicCacheable || status == CacheStatusStale {
		writer.Header().Set("Cache-Control", privateNoStore)
	}
	writer.Header().Set("ETag", etag)
	writer.Header().Set("X-Cache", status.HeaderValue())
	if status == CacheStatusStale {
		writer.Header().Set("Warning", `110 - "Response is Stale"`)
		return
	}

	if publicCacheable {
		writer.Header().Set("Cache-Control", "public, max-age=600, stale-while-revalidate=300")
	}
}

func encodeStreamingGenerateResponse(rend bgpsieve.Renderer) kithttp.EncodeResponseFunc {

	return func(ctx context.Context, writer http.ResponseWriter, response any) error {

		resp, ok := response.(*endpointGenerateResponse)
		if !ok || resp == nil {
			return fmt.Errorf("%w: unexpected generate response type %T", errUnexpectedResponse, response)
		}

		span := trace.SpanFromContext(ctx)
		fmtOpts := resp.request.FormatOptions()
		vendor := resolvedVendor(&resp.request)

		if prefersPlainText(resp.accept) {
			return streamPlainText(ctx, writer, rend, resp, vendor, fmtOpts, span)
		}

		buf := newBufferLimited(maxJSONRenderBytes)
		if err := rend.Render(ctx, buf, resp.result, vendor, fmtOpts); err != nil {
			return err
		}

		env := toGenerateEnvelope(resp, buf.String())
		body, err := newGenerateJSON(&env, resp.result, resolvedGeneration(&resp.request).IsPrefixMode())
		if err != nil {
			return err
		}

		if resp.conditionalStatus != 0 {
			if checkErr := writeEnvelope(io.Discard, body); checkErr != nil {
				return checkErr
			}

			writeConditional(writer, resp)
			return nil
		}

		setCacheResponseHeaders(writer, resp.etag, resp.cacheStatus, resp.publicCacheable)
		writer.Header().Set("Content-Type", "application/json; charset=utf-8")
		writer.WriteHeader(http.StatusOK)
		if err = writeEnvelope(writer, body); err != nil {

			abortResponse(ctx, fmt.Errorf("JSON body after headers were sent: %w", err))
		}

		return nil
	}
}

func wrapGenerateTransport(
	method string,
	sem chan struct{},
	ipExtractor *ClientIPPolicy,
	limiter *IPRateLimit,
	metrics *obs.ServiceMetrics,
	logger *slog.Logger,
	writeTimeout time.Duration,
	next http.Handler,
) http.Handler {

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {

		ctx, tel := withRequestTelemetry(request.Context())
		// Leave time to encode a timeout response before the socket deadline.
		if writeTimeout > 0 {
			const reserveFraction = 10
			bounded, cancel := context.WithTimeout(ctx, writeTimeout-min(time.Second, writeTimeout/reserveFraction))
			defer cancel()
			ctx = bounded
		}
		rec := &responseStatus{ResponseWriter: writer}
		start := time.Now()

		if metrics != nil && metrics.InFlight != nil {
			metrics.InFlight.With("method", method).Add(1)
			defer metrics.InFlight.With("method", method).Add(-1)
		}

		if limiter != nil && ipExtractor != nil {
			ip := ipExtractor.Extract(request)
			noCache := hasNoCacheDirective(request.Header.Get("Cache-Control"))
			if wait, ok := limiter.TakeN(ip, noCache, 1); !ok {
				limitErr := &errorRateLimited{retryAfter: wait}
				tel.err = limitErr
				encodeProblemJSON(ctx, limitErr, rec)
				finalizeTransportTelemetry(ctx, method, tel, rec.statusCode(), time.Since(start), metrics, logger)
				return
			}

			ctx = withBaseTokenCharged(ctx)
		}

		if sem != nil {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()

			default:
				tel.err = ErrTooManyConcurrent
				encodeProblemJSON(ctx, ErrTooManyConcurrent, rec)
				finalizeTransportTelemetry(ctx, method, tel, rec.statusCode(), time.Since(start), metrics, logger)
				return
			}
		}

		// Deferred so an aborted response, which unwinds with
		// http.ErrAbortHandler, is still counted and logged.
		defer func() {
			finalizeTransportTelemetry(ctx, method, tel, rec.statusCode(), time.Since(start), metrics, logger)
		}()

		next.ServeHTTP(rec, request.WithContext(ctx))
	})
}

func finalizeTransportTelemetry(
	ctx context.Context,
	method string,
	tel *requestTelemetry,
	statusCode int,
	elapsed time.Duration,
	metrics *obs.ServiceMetrics,
	logger *slog.Logger,
) {

	status := strconv.Itoa(statusCode)
	if errors.Is(ctx.Err(), context.Canceled) {
		status = "499"
	} else if tel.aborted {
		status = "aborted"
	}

	if metrics != nil {
		if metrics.RequestDuration != nil {
			metrics.RequestDuration.With(
				"method", method, "vendor", tel.vendor, "generation", tel.generation,
			).Observe(elapsed.Seconds())
		}

		if metrics.RequestsTotal != nil {
			metrics.RequestsTotal.With(
				"method", method, "vendor", tel.vendor, "generation", tel.generation, fieldStatus, status,
			).Add(1)
		}
	}

	if logger == nil {
		return
	}

	durMs := elapsed.Milliseconds()
	if status == "499" {
		logger.DebugContext(ctx, "client disconnected", slog.String("method", method))
		return
	}
	if statusCode >= 400 || tel.err != nil {
		logEndpointError(ctx, logger, method, tel.vendor, tel.generation, status, durMs, tel.err)
		return
	}

	logger.InfoContext(ctx, "request completed",
		slog.String("method", method),
		slog.String("vendor", tel.vendor),
		slog.String("generation", tel.generation),
		slog.String(fieldStatus, status),
		slog.Int("prefixes_v4", tel.prefixesV4),
		slog.Int("prefixes_v6", tel.prefixesV6),
		slog.Int("asns", tel.asns),
		slog.Int("irrd_queries", tel.irrdQueries),
		slog.String("cache_status", tel.cacheStatus),
		slog.Int64("duration_ms", durMs),
	)
}

func streamPlainText(
	ctx context.Context,
	writer http.ResponseWriter,
	rend bgpsieve.Renderer,
	resp *endpointGenerateResponse,
	vendor bgpsieve.Vendor,
	opts *format.Options,
	span trace.Span,
) error {

	if resp.conditionalStatus != 0 {
		// Enforce render limits even for wildcard conditions, without committing a body.
		sink := newWriteLimit(io.Discard, maxPlainTextRenderBytes)
		if err := rend.Render(ctx, sink, resp.result, vendor, opts); err != nil {
			return err
		}

		writeConditional(writer, resp)
		return nil
	}

	lazy := &lazyPlainText{
		w:               writer,
		etag:            resp.etag,
		cacheStatus:     resp.cacheStatus,
		publicCacheable: resp.publicCacheable,
		maxBytes:        maxPlainTextRenderBytes,
	}

	bufWriter, ok := bufioWriterPool.Get().(*bufio.Writer)
	if !ok || bufWriter == nil {
		bufWriter = bufio.NewWriterSize(lazy, streamBufSize)
	} else {
		bufWriter.Reset(lazy)
	}

	defer func() {
		bufWriter.Reset(io.Discard)
		bufioWriterPool.Put(bufWriter)
	}()

	if err := rend.Render(ctx, bufWriter, resp.result, vendor, opts); err != nil {
		if !lazy.committed {
			return err
		}

		abortResponse(ctx, fmt.Errorf("stream render after headers were sent: %w", err))
	}

	buffered, err := lazy.flush(bufWriter)
	if err != nil {
		if !lazy.committed {
			return err
		}

		abortResponse(ctx, fmt.Errorf("stream flush after headers were sent: %w", err))
	}

	span.AddEvent("http.stream.flushed", trace.WithAttributes(attribute.Int("http.bytes_flushed", buffered)))
	return nil
}

func encodeProblemJSON(ctx context.Context, err error, writer http.ResponseWriter) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}

	if tel := requestTelemetryFromContext(ctx); tel != nil && tel.err == nil {
		tel.err = err
	}

	var valErr *bgpsieve.ErrorValidation
	switch {
	case errors.As(err, &valErr) || errors.Is(err, expand.ErrInvalidObject) || errors.Is(err, irrd.ErrInvalidSource):
		writeProblem(writer, http.StatusBadRequest, "validation_error", err.Error())

	case errors.Is(err, ErrAdminDisabled):
		writeProblem(writer, http.StatusNotFound, "not_found", "administrative endpoint is disabled")

	case errors.Is(err, bgpsieve.ErrObjectMissing) || errors.Is(err, bgpsieve.ErrAllInvalid):
		writeProblem(writer, http.StatusNotFound, "not_found", err.Error())

	case errors.Is(err, ErrUnauthorized):
		writer.Header().Set("WWW-Authenticate", `Bearer realm="bgpsieved"`)
		writeProblem(writer, http.StatusUnauthorized, "unauthorized", "valid admin bearer token required")

	case errors.Is(err, ratelimit.ErrLimited) || errors.Is(err, ErrTooManyConcurrent):
		writer.Header().Set("Retry-After", strconv.FormatInt(retryAfterSeconds(err), 10))
		writeProblem(writer, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")

	case isLimitExceededErr(err):
		writeProblem(writer, http.StatusUnprocessableEntity, "limit_exceeded", err.Error())

	case errors.Is(err, context.DeadlineExceeded):
		writeProblem(writer, http.StatusGatewayTimeout, "upstream_timeout", "upstream IRRd request timed out")

	case errors.Is(err, irrd.ErrCircuitOpen):
		writeProblem(writer, http.StatusServiceUnavailable, "upstream_unavailable", "upstream IRRd circuit breaker is open")

	case errors.Is(err, rpki.ErrStaleData):
		writeProblem(writer, http.StatusServiceUnavailable, "rpki_stale", err.Error())

	default:
		writeProblem(writer, http.StatusBadGateway, "upstream_error", "upstream IRRd request failed")
	}
}

func writeProblem(writer http.ResponseWriter, status int, problemType, detail string) {

	writer.Header().Set("X-Content-Type-Options", "nosniff")
	if status == http.StatusServiceUnavailable {
		writer.Header().Set("Retry-After", "30")
	}

	writer.Header().Set("Cache-Control", privateNoStore)
	writer.Header().Set("Content-Type", "application/problem+json")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(map[string]any{
		"type":      problemTypeURI(problemType),
		"title":     http.StatusText(status),
		fieldStatus: status,
		"detail":    detail,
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

	return func(writer http.ResponseWriter, _ *http.Request) {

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

		writeJSON(writer, http.StatusOK, map[string]any{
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
				"max_batch_unauth":        deps.Config.Limits.MaxBatchUnauth,
				fieldMaxPrefixes:          deps.Config.Limits.MaxPrefixes,
				"rate_limit_rpm_per_ip":   deps.Config.Limits.RateLimitRPMPerIP,
			},
		})
	}
}

func makeStatusHandler(deps *ServerDeps) http.HandlerFunc {

	return func(writer http.ResponseWriter, _ *http.Request) {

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

		writeJSON(writer, http.StatusOK, map[string]any{
			fieldStatus:          overall,
			"public_polite_mode": deps.Config.IRRd.Polite.Enabled,
			"backends":           backendStates,
			"cache": map[string]any{
				"state":       cacheState,
				"hit_rate":    hitRate,
				"entries":     stats.Entries,
				"ttl_seconds": int64(deps.Config.Cache.TTL.Seconds()),
			},
			"rpki": currentRPKIStatus(deps),
			"limits": map[string]any{
				"max_objects_per_request": deps.Config.Limits.MaxObjectsPerRequest,
				"max_asns_unauth":         deps.Config.Limits.MaxASNsUnauth,
				"max_batch_unauth":        deps.Config.Limits.MaxBatchUnauth,
				fieldMaxPrefixes:          deps.Config.Limits.MaxPrefixes,
				"rate_limit_rpm_per_ip":   deps.Config.Limits.RateLimitRPMPerIP,
			},
		})
	}
}

func makeRPKIHandler(deps *ServerDeps) http.HandlerFunc {

	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, currentRPKIStatus(deps))
	}
}

func currentRPKIStatus(deps *ServerDeps) RPKIStatus {

	if deps != nil && deps.RPKIStore != nil {
		return deps.RPKIStore.Status()
	}

	return RPKIStatus{SourceType: sourceTypeNone}
}

func makeCacheStatsHandler(deps *ServerDeps) http.HandlerFunc {

	return func(writer http.ResponseWriter, r *http.Request) {

		if err := checkAdminAuth(r, deps.Config.Security.AdminToken); err != nil {
			encodeProblemJSON(r.Context(), err, writer)
			return
		}

		var stats CacheStats
		if sp, ok := deps.Cache.(CacheStatsProvider); ok {
			stats = sp.Stats()
		}

		writeJSON(writer, http.StatusOK, stats)
	}
}

func makeCacheInvalidateHandler(deps *ServerDeps) http.HandlerFunc {

	return func(writer http.ResponseWriter, request *http.Request) {

		if err := checkAdminAuth(request, deps.Config.Security.AdminToken); err != nil {
			encodeProblemJSON(request.Context(), err, writer)
			return
		}

		removed := 0
		if inv, ok := deps.Cache.(CacheInvalidator); ok {
			filter := CacheFilter{
				Backend: request.URL.Query().Get("backend"),
				Object:  request.URL.Query().Get("object"),
			}

			removed = inv.Invalidate(request.Context(), filter)
		}

		if deps.Logger != nil {
			deps.Logger.InfoContext(request.Context(), "cache invalidated",
				slog.Int("removed_entries", removed),
				slog.String("backend", request.URL.Query().Get("backend")),
			)
		}

		writer.WriteHeader(http.StatusNoContent)
	}
}

func makeAdminLogLevelHandler(adminToken string, levelVar *slog.LevelVar, logger *slog.Logger) http.HandlerFunc {

	inner := makeInternalLogLevelHandler(levelVar, logger)
	return func(writer http.ResponseWriter, request *http.Request) {

		if err := checkAdminAuth(request, adminToken); err != nil {
			encodeProblemJSON(request.Context(), err, writer)
			return
		}

		inner(writer, request)
	}
}

func makeInternalLogLevelHandler(levelVar *slog.LevelVar, logger *slog.Logger) http.HandlerFunc {

	return func(writer http.ResponseWriter, request *http.Request) {

		if levelVar == nil {
			writeProblem(writer, http.StatusNotImplemented, "not_implemented", "dynamic log level is unavailable")
			return
		}

		var payload struct {
			Level string `json:"level"`
		}

		if err := json.NewDecoder(io.LimitReader(request.Body, maxAdminLogLevelBodyBytes)).Decode(&payload); err != nil {
			writeProblem(writer, http.StatusBadRequest, "validation_error", "invalid JSON payload")
			return
		}

		lvl, err := obs.ParseLogLevel(payload.Level)
		if err != nil {
			writeProblem(writer, http.StatusBadRequest, "validation_error", err.Error())
			return
		}

		levelVar.Set(lvl)
		if logger != nil {
			logger.InfoContext(request.Context(), "log level updated", slog.String("level", strings.ToLower(lvl.String())))
		}

		writeJSON(writer, http.StatusOK, map[string]string{"level": strings.ToLower(lvl.String())})
	}
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{fieldStatus: "ok"})
}

func handleRobotsTxt(w http.ResponseWriter, _ *http.Request) {

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, "User-agent: *\nDisallow: /v1/\n"); err != nil {
		return
	}
}

func makeReadyzHandler(deps *ServerDeps) http.HandlerFunc {

	return func(writer http.ResponseWriter, _ *http.Request) {

		if deps.Ready != nil && !deps.Ready.Load() {
			writeJSON(writer, http.StatusServiceUnavailable, map[string]string{fieldStatus: "draining"})
			return
		}

		writeJSON(writer, http.StatusOK, map[string]string{fieldStatus: "ready"})
	}
}

func wrapAdminRateLimit(extractor *ClientIPPolicy, limiter *IPRateLimit, next http.Handler) http.Handler {

	if limiter == nil {
		return next
	}

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {

		ip := extractor.Extract(request)
		if wait, ok := limiter.TakeN(ip, false, 1); !ok {
			encodeProblemJSON(request.Context(), &errorRateLimited{retryAfter: wait}, writer)
			return
		}

		next.ServeHTTP(writer, request)
	})
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", privateNoStore)

	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		return
	}
}

func writeConditional(writer http.ResponseWriter, resp *endpointGenerateResponse) {

	setCacheResponseHeaders(writer, resp.etag, resp.cacheStatus, resp.publicCacheable)
	if resp.conditionalStatus == http.StatusPreconditionFailed {
		writer.Header().Set("Cache-Control", "no-store")
	}

	writer.WriteHeader(resp.conditionalStatus)
}

func writeEnvelope(writer io.Writer, body *generateJSON) error {

	buffered := bufio.NewWriterSize(newWriteLimit(writer, maxJSONResponseBytes), streamBufSize)
	if err := body.writeTo(buffered); err != nil {
		return err
	}

	if err := buffered.WriteByte('\n'); err != nil {
		return fmt.Errorf("write response terminator: %w", err)
	}

	if err := buffered.Flush(); err != nil {
		return fmt.Errorf("flush response: %w", err)
	}

	return nil
}
