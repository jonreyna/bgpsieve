package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	stdprometheus "github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/internal/obs"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
	"github.com/jonreyna/bgpsieve/radix"
)

type testStack struct {
	handler       http.Handler
	server        *irrdtest.Server
	cache         *httpapi.MemoryCache
	backendStatus *httpapi.BackendStatus
	ready         *atomic.Bool
	levelVar      *slog.LevelVar
	promReg       *stdprometheus.Registry
	spanRecorder  *tracetest.SpanRecorder
	logBuf        *bytes.Buffer
	expandCalls   *atomic.Int64
	transformCall *atomic.Int64
}

func newTestStack(t *testing.T, mutateCfg func(*config.Config)) *testStack {

	t.Helper()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	pool := irrd.NewPool(&irrd.PoolConfig{DialTimeout: 2 * time.Second})
	t.Cleanup(func() {
		_ = pool.Close()
		_ = srv.Close()
	})

	srv.SetFixture("", "!iAS-ELTEL,1", "AS20597", "AS34102")
	srv.SetFixture("", "!gas20597", "81.9.0.0/22", "81.9.0.0/24", "81.9.1.0/24", "10.0.0.0/24")
	srv.SetFixture("", "!gas34102", "81.9.2.0/24")
	srv.SetFixture("", "!6as20597", "2001:db8::/32", "2001:db8:1::/48")
	srv.SetFixture("RIPE", "!iAS-PINNED,1", "AS20597")
	srv.SetFixture("RIPE", "!gas20597", "81.9.0.0/24")

	cfg := config.Default()
	cfg.IRRd.DefaultBackend = "local"
	cfg.IRRd.Backends = map[string]string{"local": srv.Addr()}
	cfg.Limits.RateLimitRPMPerIP = 0
	cfg.Limits.NoCacheLimitRPMPerIP = 0
	cfg.Cache.TTL = 5 * time.Minute
	cfg.Cache.StaleTTL = 30 * time.Minute
	cfg.Security.AdminToken = "test-admin-secret"
	if mutateCfg != nil {
		mutateCfg(cfg)
	}

	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	tracer := tp.Tracer("httpapi.test")

	promReg := stdprometheus.NewRegistry()
	svcMetrics := obs.ServiceMetricsPrometheus(promReg)

	var logBuf bytes.Buffer
	levelVar := new(slog.LevelVar)
	levelVar.Set(slog.LevelInfo)
	logger, err := obs.NewLogger(&logBuf, "json", levelVar)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}

	cache := httpapi.NewMemoryCache(cfg.Cache.MaxEntries, cfg.Cache.TTL, cfg.Cache.StaleTTL)
	var expandCalls, transformCalls atomic.Int64

	baseExp := bgpsieve.NewExpander(pool)
	countedExp := bgpsieve.ExpanderFunc(func(ctx context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
		expandCalls.Add(1)
		return baseExp.Expand(ctx, req)
	})

	exp := bgpsieve.ExpanderChain(
		obs.ExpanderMiddlewareLog(logger),
		obs.ExpanderMiddlewareMetrics(svcMetrics),
		obs.ExpanderMiddlewareTrace(tracer),
		httpapi.ExpanderMiddlewareCache(cache, &httpapi.CacheMiddlewareOptions{
			TTL:             cfg.Cache.TTL,
			StaleTTL:        cfg.Cache.StaleTTL,
			UpstreamTimeout: cfg.IRRd.UpstreamTimeout,
			Metrics:         svcMetrics,
			Logger:          logger,
		}),
	)(countedExp)

	baseXform := bgpsieve.DefaultTransformer()
	countedXform := bgpsieve.TransformerFunc(func(ctx context.Context, raw *bgpsieve.RawResult, opts *bgpsieve.TransformOptions) (*bgpsieve.Result, error) {
		transformCalls.Add(1)
		return baseXform.Transform(ctx, raw, opts)
	})

	xform := obs.TransformerMiddlewareTrace(tracer)(countedXform)
	rend := obs.RendererMiddlewareTrace(tracer)(bgpsieve.NewRenderer(format.DefaultRegistry()))

	ready := new(atomic.Bool)
	ready.Store(true)

	statusTracker := httpapi.NewBackendStatus([]string{"local"})
	limiter := httpapi.NewIPRateLimit(cfg.Limits.RateLimitRPMPerIP, cfg.Limits.NoCacheLimitRPMPerIP, cfg.Limits.MaxTrackedClientIPs)

	handler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:        cfg,
		Version:       "1.0.0-test",
		Registry:      format.DefaultRegistry(),
		Expander:      exp,
		Transformer:   xform,
		Renderer:      rend,
		Cache:         cache,
		Limiter:       limiter,
		BackendStatus: statusTracker,
		Metrics:       svcMetrics,
		Tracer:        tracer,
		Logger:        logger,
		LevelVar:      levelVar,
		Ready:         ready,
	})

	return &testStack{
		handler:       handler,
		server:        srv,
		cache:         cache,
		backendStatus: statusTracker,
		ready:         ready,
		levelVar:      levelVar,
		promReg:       promReg,
		spanRecorder:  recorder,
		logBuf:        &logBuf,
		expandCalls:   &expandCalls,
		transformCall: &transformCalls,
	}
}

func TestGenerateStreamingETagCrossVendorCacheAndConvenienceRoutes(t *testing.T) {

	t.Parallel()

	state := newTestStack(t, nil)

	// 1. First POST /v1/generate (Cisco JSON) -> MISS.
	body := `{"vendor":"cisco","generation":"prefix_list","name":"ELTEL","objects":["AS-ELTEL"],"aggregate":true,"strip_bogons":true}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	rec := httptest.NewRecorder()
	state.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("first generate: code=%d x-cache=%q body=%s", rec.Code, rec.Header().Get("X-Cache"), rec.Body.String())
	}

	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected non-empty ETag header")
	}

	var env httpapi.GenerateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}

	if env.Stats.BogonsStripped != 1 || env.Stats.CacheHit || len(env.Entries) == 0 || !strings.Contains(env.Config, "ip prefix-list ELTEL") {
		t.Fatalf("unexpected envelope: %+v", env)
	}

	// 2. Second request for DIFFERENT vendor (Juniper text/plain) -> vendor-agnostic raw cache HIT!
	bodyJun := `{"vendor":"juniper","generation":"eacl","name":"eltel/spec","objects":["AS-ELTEL"],"aggregate":true,"strip_bogons":true,"match":"community blackhole"}`
	req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(bodyJun))
	req2.Header.Set("Accept", "text/plain")
	rec2 := httptest.NewRecorder()
	state.handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK || rec2.Header().Get("X-Cache") != "HIT" || !strings.HasPrefix(rec2.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("second generate (text/plain): code=%d x-cache=%q ct=%q", rec2.Code, rec2.Header().Get("X-Cache"), rec2.Header().Get("Content-Type"))
	}

	if !strings.Contains(rec2.Body.String(), "term spec {") || state.expandCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream expansion + juniper text output, calls=%d out=%s", state.expandCalls.Load(), rec2.Body.String())
	}

	// 3. Matching POST conditions apply after transformation.
	beforeTransform := state.transformCall.Load()
	req3 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(body))
	req3.Header.Set("If-None-Match", etag)
	rec3 := httptest.NewRecorder()
	state.handler.ServeHTTP(rec3, req3)

	if rec3.Code != http.StatusPreconditionFailed || rec3.Body.Len() != 0 {
		t.Fatalf("412 check: code=%d body=%q", rec3.Code, rec3.Body.String())
	}

	if state.transformCall.Load() != beforeTransform+1 {
		t.Fatal("expected transformation before checking the condition")
	}

	// 4. Cache-Control: no-cache forces a fresh upstream expansion.
	req4 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(body))
	req4.Header.Set("Cache-Control", "no-cache")
	rec4 := httptest.NewRecorder()
	state.handler.ServeHTTP(rec4, req4)

	if rec4.Code != http.StatusOK || state.expandCalls.Load() != 2 {
		t.Fatalf("no-cache refresh: code=%d expandCalls=%d", rec4.Code, state.expandCalls.Load())
	}

	// 5. Convenience GET endpoints: prefix-lists, as-paths (in & out), as-sets.
	for _, test := range []struct {
		path   string
		substr string
	}{
		{"/v1/prefix-lists/cisco/AS-ELTEL?af=4&aggregate=true&strip_bogons=true&name=P1&refine_high=24", "ip prefix-list P1"},
		{"/v1/prefix-lists/juniper/RIPE::AS-PINNED?af=4&name=PIN", "prefix-list PIN"},
		{"/v1/as-paths/cisco/AS-ELTEL?direction=in&asn=20597&name=AP", "ip as-path access-list AP"},
		{"/v1/as-paths/juniper/AS-ELTEL?direction=out&asn=20597", "as-path"},
		{"/v1/as-sets/juniper/AS-ELTEL?name=ASGRP", "as-list-group ASGRP"},
	} {
		gReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, test.path, http.NoBody)
		gReq.Header.Set("Accept", "text/plain")
		gRec := httptest.NewRecorder()
		state.handler.ServeHTTP(gRec, gReq)
		if gRec.Code != http.StatusOK || !strings.Contains(gRec.Body.String(), test.substr) {
			t.Errorf("GET %s: code=%d body=%q, want %q", test.path, gRec.Code, gRec.Body.String(), test.substr)
		}
	}
}

func TestInfoStatusHealthAdminAndSecurity(t *testing.T) {

	t.Parallel()

	state := newTestStack(t, func(c *config.Config) {
		c.Server.CORSAllowedOrigins = []string{"https://netbox.example.net"}
	})

	// /v1/info attribution & allowlisted backends.
	rec := httptest.NewRecorder()
	state.handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/info", http.NoBody))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Alexandre Snarskii") || !strings.Contains(rec.Body.String(), `"local"`) {
		t.Fatalf("/v1/info unexpected: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// /v1/status starts in warming_up (< 10 lookups) and omits sensitive fields.
	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/status", http.NoBody))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"warming_up"`) {
		t.Fatalf("/v1/status warming_up unexpected: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Drive 10 lookups -> /v1/status transitions to "active".
	for range 10 {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/prefix-lists/cisco/AS-ELTEL", http.NoBody)
		state.handler.ServeHTTP(httptest.NewRecorder(), r)
	}

	state.backendStatus.SetState("local", irrd.CircuitOpen)
	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/status", http.NoBody))
	body := rec.Body.String()
	if !strings.Contains(body, `"state":"active"`) || !strings.Contains(body, `"degraded_stale"`) {
		t.Fatalf("/v1/status active+degraded unexpected: %s", body)
	}

	// Privacy invariant: /v1/status must never expose AS-ELTEL or goroutines/heap.
	if strings.Contains(body, "AS-ELTEL") || strings.Contains(body, "goroutine") || strings.Contains(body, "heap") {
		t.Fatalf("/v1/status leaked private/internal data: %s", body)
	}

	// Admin endpoints reject missing/bad token and accept valid bearer token.
	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/cache/stats", http.NoBody))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /v1/cache/stats code = %d, want 401", rec.Code)
	}

	authReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/cache/stats", http.NoBody)
	authReq.Header.Set("Authorization", "Bearer test-admin-secret")
	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, authReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"hits":9`) {
		t.Fatalf("auth /v1/cache/stats code=%d body=%s", rec.Code, rec.Body.String())
	}

	delReq := httptest.NewRequestWithContext(context.Background(), http.MethodDelete, "/v1/cache?object=AS-ELTEL&backend=local", http.NoBody)
	delReq.Header.Set("Authorization", "Bearer test-admin-secret")
	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, delReq)
	if rec.Code != http.StatusNoContent || state.cache.Stats().Entries != 0 {
		t.Fatalf("DELETE /v1/cache code=%d entries=%d", rec.Code, state.cache.Stats().Entries)
	}

	// Dynamic log-level toggle via PUT /admin/log-level.
	lvlReq := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/admin/log-level", strings.NewReader(`{"level":"debug"}`))
	lvlReq.Header.Set("Authorization", "Bearer test-admin-secret")
	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, lvlReq)
	if rec.Code != http.StatusOK || state.levelVar.Level() != slog.LevelDebug {
		t.Fatalf("PUT /admin/log-level code=%d level=%v", rec.Code, state.levelVar.Level())
	}

	// Healthz / Readyz transitions.
	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz code=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz ready code=%d", rec.Code)
	}

	state.ready.Store(false)
	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", http.NoBody))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz draining code=%d, want 503", rec.Code)
	}

	// CORS allowlist preflight.
	optReq := httptest.NewRequestWithContext(context.Background(), http.MethodOptions, "/v1/generate", http.NoBody)
	optReq.Header.Set("Origin", "https://netbox.example.net")
	rec = httptest.NewRecorder()
	state.handler.ServeHTTP(rec, optReq)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://netbox.example.net" {
		t.Fatalf("CORS preflight failed: code=%d hdr=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// SSRF non-allowlisted backend, IRRd injection, and max_prefixes 422.
	for _, test := range []struct {
		name     string
		payload  string
		wantCode int
	}{
		{"ssrf_arbitrary_host", `{"backend":"169.254.169.254:43","objects":["AS-ELTEL"]}`, http.StatusBadRequest},
		{"irrd_newline_injection", `{"objects":["AS-ELTEL\n!q"]}`, http.StatusBadRequest},
		{"unknown_json_field", `{"objects":["192.0.2.0/24"],"bogus":1}`, http.StatusBadRequest},
		{"max_prefixes_422", `{"objects":["AS-ELTEL"],"max_prefixes":1}`, http.StatusUnprocessableEntity},
	} {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(test.payload))
		w := httptest.NewRecorder()
		state.handler.ServeHTTP(w, r)
		if w.Code != test.wantCode || w.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s: code=%d ct=%q body=%s, want %d", test.name, w.Code, w.Header().Get("Content-Type"), w.Body.String(), test.wantCode)
		}
	}

	// Internal metrics + pprof server.
	metricsHandler := httpapi.NewAdminMetricsHandler(state.promReg, state.levelVar, true, "test-admin-secret", nil)
	rec = httptest.NewRecorder()
	metricsHandler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", http.NoBody))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bgpsieve_requests_total") {
		t.Fatalf("internal /metrics failed: code=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	metricsHandler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/debug/pprof/", http.NoBody))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated profile returned %d", rec.Code)
	}

	authorized := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/debug/pprof/", http.NoBody)
	authorized.Header.Set("Authorization", "Bearer test-admin-secret")
	rec = httptest.NewRecorder()
	metricsHandler.ServeHTTP(rec, authorized)
	if rec.Code != http.StatusOK {
		t.Fatalf("internal /debug/pprof/ failed: code=%d", rec.Code)
	}
}

func TestPerIPLimiterAndTrustedProxyExtraction(t *testing.T) {

	t.Parallel()

	ext := httpapi.NewClientIPPolicy("CF-Connecting-IP", []string{"10.0.0.0/8", "172.16.0.0/12"})

	// Untrusted RemoteAddr ignores spoofed proxy headers.
	r1 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
	r1.RemoteAddr = "198.51.100.7:1234"
	r1.Header.Set("Cf-Connecting-Ip", "203.0.113.9")
	if got := ext.Extract(r1); got != "198.51.100.7" {
		t.Fatalf("untrusted proxy extract = %q, want 198.51.100.7", got)
	}

	// Trusted proxy honors CF-Connecting-IP.
	r2 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
	r2.RemoteAddr = "10.1.2.3:443"
	r2.Header.Set("Cf-Connecting-Ip", "203.0.113.9")
	if got := ext.Extract(r2); got != "203.0.113.9" {
		t.Fatalf("CF-Connecting-IP extract = %q, want 203.0.113.9", got)
	}

	// Trusted proxy with CF-Connecting-IP configured does not fall back to XFF.
	r3 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
	r3.RemoteAddr = "10.1.2.3:443"
	r3.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.42, 172.16.0.5")
	if got := ext.Extract(r3); got != "10.1.2.3" {
		t.Fatalf("dedicated header should not fall back to XFF: got %q, want 10.1.2.3", got)
	}

	// Trusted proxy with X-Forwarded-For extracts rightmost untrusted hop across multiple header lines.
	xffExt := httpapi.NewClientIPPolicy("X-Forwarded-For", []string{"10.0.0.0/8", "172.16.0.0/12"})
	r4 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
	r4.RemoteAddr = "10.1.2.3:443"
	r4.Header.Add("X-Forwarded-For", "1.1.1.1")
	r4.Header.Add("X-Forwarded-For", "203.0.113.42, 172.16.0.5")
	if got := xffExt.Extract(r4); got != "203.0.113.42" {
		t.Fatalf("XFF rightmost untrusted = %q, want 203.0.113.42", got)
	}

	// Bounded LRU eviction prevents memory exhaustion under IP spoofing.
	lim := httpapi.NewIPRateLimit(2, 1, 3)
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"} {
		if !lim.Allow(ip, false) {
			t.Fatalf("first request for %s unexpectedly limited", ip)
		}
	}

	if lim.TrackedIPs() != 3 {
		t.Fatalf("TrackedIPs = %d, want 3 (bounded LRU)", lim.TrackedIPs())
	}

	// Enforce 429 + Retry-After on HTTP stack.
	state := newTestStack(t, func(c *config.Config) {
		c.Limits.RateLimitRPMPerIP = 1
		c.Limits.NoCacheLimitRPMPerIP = 1
	})

	reqA := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/prefix-lists/cisco/192.0.2.0/24", http.NoBody)
	_ = reqA
	req1 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["192.0.2.0/24"]}`))
	req1.RemoteAddr = "198.51.100.10:5000"
	rec1 := httptest.NewRecorder()
	state.handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first allowed request code = %d", rec1.Code)
	}

	req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["192.0.2.0/24"]}`))
	req2.RemoteAddr = "198.51.100.10:5001"
	rec2 := httptest.NewRecorder()
	state.handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests || rec2.Header().Get("Retry-After") == "" {
		t.Fatalf("rate-limited response: code=%d retry-after=%q", rec2.Code, rec2.Header().Get("Retry-After"))
	}
}

func TestDetachedSingleflightCoalescingAndStaleIfError(t *testing.T) {

	t.Parallel()

	cache := httpapi.NewMemoryCache(16, 20*time.Millisecond, 5*time.Minute)
	now := time.Now()
	var lock sync.Mutex
	nowFn := func() time.Time {
		lock.Lock()
		defer lock.Unlock()
		return now
	}

	var calls atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})
	var failUpstream atomic.Bool

	stub := bgpsieve.ExpanderFunc(func(ctx context.Context, _ *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {

		n := calls.Add(1)
		if n == 1 {
			close(started)
			<-release
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if failUpstream.Load() {
			return nil, errors.New("upstream down")
		}

		v4 := radix.IPv4Tree()
		v4.Insert(netip.MustParsePrefix("81.9.0.0/24"))
		return &bgpsieve.RawResult{V4: v4, IRRdQueries: 1}, nil
	})

	middleware := httpapi.ExpanderMiddlewareCache(cache, &httpapi.CacheMiddlewareOptions{
		TTL:             20 * time.Millisecond,
		StaleTTL:        5 * time.Minute,
		UpstreamTimeout: 5 * time.Second,
		Now:             nowFn,
	})(stub)

	req := &bgpsieve.ExpandRequest{Backend: "local", Objects: []string{"AS-ELTEL"}, AddressFamily: bgpsieve.IPv4, ExpandPrefixes: true}

	// Caller A starts expansion, then cancels its context mid-flight.
	ctxA, cancelA := context.WithCancel(context.Background())
	errChA := make(chan error, 1)
	go func() {
		_, err := middleware.Expand(ctxA, req)
		errChA <- err
	}()

	<-started

	// 49 concurrent callers join the same singleflight group.
	const waiters = 49
	var group sync.WaitGroup
	errs := make(chan error, waiters)
	for range waiters {
		group.Go(func() {

			res, err := middleware.Expand(context.Background(), req)
			if err != nil || res == nil || res.V4.Len() != 1 {
				errs <- errors.New("waiter failed")
			}
		})
	}

	// Cancel Caller A while upstream is still blocked; detached ctx MUST keep running!
	cancelA()
	if err := <-errChA; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller A err = %v, want context.Canceled", err)
	}

	close(release)
	group.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("coalesced waiter failed after caller A canceled: %v", err)
	}

	if calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want exactly 1", calls.Load())
	}

	// Advance clock past fresh TTL (within StaleTTL) and simulate upstream outage -> stale-if-error!
	lock.Lock()
	now = now.Add(time.Minute)
	lock.Unlock()
	failUpstream.Store(true)

	staleRes, err := middleware.Expand(context.Background(), req)
	if err != nil || staleRes == nil || staleRes.V4.Len() != 1 {
		t.Fatalf("stale-if-error failed: res=%v err=%v", staleRes, err)
	}

	if cache.Stats().StaleServed != 1 {
		t.Fatalf("StaleServed = %d, want 1", cache.Stats().StaleServed)
	}
}

func TestHTTPConcurrentMultiVendorRaceStress(t *testing.T) {

	t.Parallel()

	state := newTestStack(t, func(c *config.Config) {
		c.Limits.MaxConcurrentRequests = 128
	})

	vendors := []string{"cisco", "cisco-xr", "juniper", "json", "bird", "openbgpd", "nokia", "nokia-md", "huawei"}

	var group sync.WaitGroup
	errCh := make(chan error, 100)
	for i := range 100 {
		idx := i
		group.Go(func() {

			value := vendors[idx%len(vendors)]
			payload := `{"vendor":"` + value + `","objects":["AS-ELTEL"],"strip_bogons":true}`
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(payload))
			if idx%2 == 0 {
				req.Header.Set("Accept", "text/plain")
			}

			rec := httptest.NewRecorder()
			state.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
				errCh <- errors.New("stress request failed: " + value)
			}
		})
	}

	group.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestEdgeCasesCacheEvictionAdminDisabledAndProblemCodes(t *testing.T) {

	t.Parallel()

	// MemoryCache LRU eviction + StaleUntil expiration.
	cache := httpapi.NewMemoryCache(2, time.Minute, time.Minute)
	now := time.Now()
	cache.Set(context.Background(), "k1", &httpapi.CachedExpansion{Backend: "b1", Objects: []string{"AS1"}, StaleUntil: now.Add(time.Minute)})
	cache.Set(context.Background(), "k2", &httpapi.CachedExpansion{Backend: "b2", Objects: []string{"AS2"}, StaleUntil: now.Add(time.Minute)})
	cache.Set(context.Background(), "k3", &httpapi.CachedExpansion{Backend: "b3", Objects: []string{"AS3"}, StaleUntil: now.Add(-time.Second)})

	if cache.Stats().Evictions != 1 {
		t.Fatalf("Evictions = %d, want 1", cache.Stats().Evictions)
	}

	if _, ok := cache.Get(context.Background(), "k3"); ok {
		t.Fatal("expected expired k3 to miss")
	}

	// Admin endpoints return 404 when admin_token is unset, plus error mappings for 503/504/400.
	cfg := config.Default()
	cfg.IRRd.DefaultBackend = "local"
	cfg.IRRd.Backends = map[string]string{"local": "127.0.0.1:43"}
	cfg.Limits.RateLimitRPMPerIP = 0
	cfg.Limits.NoCacheLimitRPMPerIP = 0
	cfg.Security.AdminToken = ""

	var mode atomic.Int32
	stubExp := bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {

		switch mode.Load() {
		case 1:
			return nil, irrd.ErrCircuitOpen

		case 2:
			return nil, context.DeadlineExceeded

		default:
			return nil, errors.New("upstream broke")
		}
	})

	handler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:   cfg,
		Version:  "test",
		Expander: stubExp,
	})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/cache/stats", http.NoBody))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled admin code = %d, want 404", rec.Code)
	}

	for _, test := range []struct {
		m    int32
		want int
	}{
		{0, http.StatusBadGateway},
		{1, http.StatusServiceUnavailable},
		{2, http.StatusGatewayTimeout},
	} {
		mode.Store(test.m)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["AS-X"]}`)))
		if w.Code != test.want {
			t.Errorf("mode %d: code=%d, want %d (body=%s)", test.m, w.Code, test.want, w.Body.String())
		}
	}

	// Convenience query validation errors.
	for _, query := range []string{
		"/v1/prefix-lists/cisco/AS1?asn=bad",
		"/v1/prefix-lists/cisco/AS1?max_prefixes=bad",
		"/v1/prefix-lists/cisco/AS1?refine_low=999",
		"/v1/prefix-lists/cisco/AS1?refine_high=999",
		"/v1/prefix-lists/cisco/AS1?max_length=999",
		"/v1/prefix-lists/cisco/AS1?max_depth=bad",
		"/v1/prefix-lists/juniper/192.0.2.0?af=6&sources=RIPE",
		"/v1/prefix-lists/juniper/192.0.2.0?af=mixed",
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, query, http.NoBody))
		if w.Code < 400 {
			t.Errorf("GET %s expected error status, got %d", query, w.Code)
		}
	}
}

func TestPR8ReviewRegressions(t *testing.T) {

	t.Parallel()

	// 1. ETag must reflect resolved formatter ASN when asn32 is toggled on Cisco with 32-bit as_number
	// in bgpq3 mode, the only mode where asn32 matters.
	state := newTestStack(t, func(c *config.Config) {
		c.Server.CORSAllowedOrigins = []string{"https://netbox.example.net"}
	})

	req16 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate",
		strings.NewReader(`{"compat":"bgpq3","vendor":"cisco","generation":"as-path","as_number":65536,"asn32":false,"objects":["AS100"]}`))
	rec16 := httptest.NewRecorder()
	state.handler.ServeHTTP(rec16, req16)
	if rec16.Code != http.StatusOK || !strings.Contains(rec16.Body.String(), "23456") {
		t.Fatalf("asn32=false failed: code=%d body=%s", rec16.Code, rec16.Body.String())
	}

	etag16 := rec16.Header().Get("ETag")
	req32 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate",
		strings.NewReader(`{"compat":"bgpq3","vendor":"cisco","generation":"as-path","as_number":65536,"asn32":true,"objects":["AS100"]}`))
	req32.Header.Set("If-None-Match", etag16)
	rec32 := httptest.NewRecorder()
	state.handler.ServeHTTP(rec32, req32)
	if rec32.Code != http.StatusOK || rec32.Header().Get("ETag") == etag16 || !strings.Contains(rec32.Body.String(), "65536") {
		t.Fatalf("asn32=true false 304 or identical ETag: code=%d etag16=%s etag32=%s body=%s",
			rec32.Code, etag16, rec32.Header().Get("ETag"), rec32.Body.String())
	}

	// 2. Trailing data after JSON value must be rejected with 400.
	trailRec := httptest.NewRecorder()
	state.handler.ServeHTTP(trailRec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate",
		strings.NewReader(`{"objects":["192.0.2.0/24"]} garbage`)))
	if trailRec.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON code=%d, want 400", trailRec.Code)
	}

	// 3. CORS advertises PUT for /admin/log-level.
	optReq := httptest.NewRequestWithContext(context.Background(), http.MethodOptions, "/admin/log-level", http.NoBody)
	optReq.Header.Set("Origin", "https://netbox.example.net")
	optRec := httptest.NewRecorder()
	state.handler.ServeHTTP(optRec, optReq)
	if !strings.Contains(optRec.Header().Get("Access-Control-Allow-Methods"), "PUT") {
		t.Fatalf("CORS methods missing PUT: %q", optRec.Header().Get("Access-Control-Allow-Methods"))
	}

	// 4. Uncached passthrough (TTL=0) still enforces UpstreamTimeout.
	noCacheExp := httpapi.ExpanderMiddlewareCache(nil, &httpapi.CacheMiddlewareOptions{
		TTL:             0,
		UpstreamTimeout: 20 * time.Millisecond,
	})(bgpsieve.ExpanderFunc(func(ctx context.Context, _ *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}))

	if _, err := noCacheExp.Expand(context.Background(), &bgpsieve.ExpandRequest{Objects: []string{"AS100"}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("uncached UpstreamTimeout err=%v, want context.DeadlineExceeded", err)
	}

	// 5. Stale fallback rechecks nowFn() at failure time (does not serve entry expired during upstream call).
	cache := httpapi.NewMemoryCache(8, time.Second, 5*time.Second)
	var clockMu sync.Mutex
	curTime := time.Now()
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	expKey := &bgpsieve.ExpandRequest{Backend: "local", Objects: []string{"AS-STALE"}}
	cache.Set(context.Background(), httpapi.CacheKey(expKey), &httpapi.CachedExpansion{
		Raw:        &bgpsieve.RawResult{V4: radix.IPv4Tree()},
		StoredAt:   curTime.Add(-2 * time.Second),
		ExpiresAt:  curTime.Add(-1 * time.Second),
		StaleUntil: curTime.Add(2 * time.Second),
	})

	staleMW := httpapi.ExpanderMiddlewareCache(cache, &httpapi.CacheMiddlewareOptions{
		TTL:      time.Second,
		StaleTTL: 5 * time.Second,
		Now:      nowFn,
	})(bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {

		// Advance clock past StaleUntil while upstream call is executing.
		clockMu.Lock()
		curTime = curTime.Add(10 * time.Second)
		clockMu.Unlock()
		return nil, errors.New("upstream failed late")
	}))

	if _, err := staleMW.Expand(context.Background(), expKey); err == nil {
		t.Fatal("expected error when StaleUntil expired during upstream failure")
	}

	// 6. Shared concurrency semaphore across routes held through rendering + pre/post-commit text/plain error handling.
	cfg := config.Default()
	cfg.IRRd.DefaultBackend = "local"
	cfg.IRRd.Backends = map[string]string{"local": "127.0.0.1:43"}
	cfg.Limits.RateLimitRPMPerIP = 0
	cfg.Limits.NoCacheLimitRPMPerIP = 0
	cfg.Limits.MaxConcurrentRequests = 1

	renderEntered := make(chan struct{})
	renderRelease := make(chan struct{})
	var renderMode atomic.Int32

	rend := bgpsieve.RendererFunc(func(_ context.Context, writer io.Writer, _ *bgpsieve.Result, _ bgpsieve.Vendor, _ *format.Options) error {

		switch renderMode.Load() {
		case 1:
			close(renderEntered)
			<-renderRelease
			_, err := writer.Write([]byte("ok\n"))
			return err

		case 2:
			return errors.New("pre-commit template failure")

		case 3:
			// Exceed 32 KiB buffer to commit headers, then fail mid-stream.
			if _, err := writer.Write(bytes.Repeat([]byte("a"), 40*1024)); err != nil {
				return err
			}

			return errors.New("post-commit stream failure")

		default:
			_, err := writer.Write([]byte("ok\n"))
			return err
		}
	})

	handler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:  cfg,
		Version: "test",
		Expander: bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			return &bgpsieve.RawResult{}, nil
		}),
		Transformer: bgpsieve.DefaultTransformer(),
		Renderer:    rend,
	})

	// 6a. Hold slot in render on POST /v1/generate -> GET /v1/prefix-lists must be rejected with 429!
	renderMode.Store(1)
	done1 := make(chan int, 1)
	go func() {

		r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["192.0.2.0/24"]}`))
		r.Header.Set("Accept", "text/plain")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		done1 <- w.Code
	}()

	<-renderEntered
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/prefix-lists/cisco/192.0.2.0", http.NoBody))
	close(renderRelease)

	if code1 := <-done1; code1 != http.StatusOK {
		t.Fatalf("first request code=%d, want 200", code1)
	}

	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("cross-route concurrent request during render got code=%d, want 429", second.Code)
	}

	// 6b. Pre-commit text/plain render error returns clean 502 application/problem+json.
	renderMode.Store(2)
	rPre := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["192.0.2.0/24"]}`))
	rPre.Header.Set("Accept", "text/plain")
	wPre := httptest.NewRecorder()
	handler.ServeHTTP(wPre, rPre)
	if wPre.Code != http.StatusBadGateway || wPre.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("pre-commit render error: code=%d ct=%q body=%q", wPre.Code, wPre.Header().Get("Content-Type"), wPre.Body.String())
	}

	// 6c. Post-commit text/plain stream error aborts the response and does NOT
	// append problem+json onto the committed body.
	renderMode.Store(3)
	rPost := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["192.0.2.0/24"]}`))
	rPost.Header.Set("Accept", "text/plain")
	wPost := httptest.NewRecorder()
	if !serveAllowingAbort(handler, wPost, rPost) {
		t.Fatal("post-commit stream error finished the response, want it aborted")
	}

	if strings.Contains(wPost.Body.String(), `"type":`) {
		t.Fatalf("post-commit stream error leaked problem JSON: tail=%q", wPost.Body.String()[max(0, wPost.Body.Len()-120):])
	}
}

func TestStrictTransportSecurityHeader(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name   string
		maxAge time.Duration
		path   string
		want   string
	}{
		{name: "disabled_by_default", maxAge: 0, path: "/healthz", want: ""},
		{name: "one_year_on_health", maxAge: 8760 * time.Hour, path: "/healthz", want: "max-age=31536000"},
		{name: "one_year_on_api", maxAge: 8760 * time.Hour, path: "/v1/info", want: "max-age=31536000"},
		{name: "rounds_down_to_seconds", maxAge: 1500 * time.Millisecond, path: "/healthz", want: "max-age=1"},
		{name: "under_one_second_sends_none", maxAge: 500 * time.Millisecond, path: "/healthz", want: ""},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			st := newTestStack(t, func(c *config.Config) { c.Server.HSTSMaxAge = test.maxAge })
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, test.path, http.NoBody)
			rec := httptest.NewRecorder()
			st.handler.ServeHTTP(rec, req)

			if got := rec.Header().Get("Strict-Transport-Security"); got != test.want {
				t.Fatalf("Strict-Transport-Security = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRateLimitedRetryAfter(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name string
		rpm  int
		want string
	}{
		{name: "six_per_minute_waits_ten_seconds", rpm: 6, want: "10"},
		{name: "one_per_minute_waits_a_minute", rpm: 1, want: "60"},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			state := newTestStack(t, func(c *config.Config) { c.Limits.RateLimitRPMPerIP = test.rpm })
			var rec *httptest.ResponseRecorder
			for range test.rpm + 1 {
				req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/prefix-lists/cisco/AS20597", http.NoBody)
				req.RemoteAddr = "198.51.100.20:5000"
				rec = httptest.NewRecorder()
				state.handler.ServeHTTP(rec, req)
			}

			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("request %d status = %d, want 429", test.rpm+1, rec.Code)
			}

			if got := rec.Header().Get("Retry-After"); got != test.want {
				t.Fatalf("Retry-After = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRetryAfterSeconds(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name string
		err  error
		want int64
	}{
		{name: "concurrency_limit_is_one_second", err: httpapi.ErrTooManyConcurrent, want: 1},
		{name: "unrelated_error_is_one_second", err: errors.New("other"), want: 1},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			if got := httpapi.ExportRetryAfterSeconds(test.err); got != test.want {
				t.Fatalf("ExportRetryAfterSeconds(%v) = %d, want %d", test.err, got, test.want)
			}
		})
	}
}

func TestSafetyOptionsNoDeleteAndFailOnMissing(t *testing.T) {

	t.Parallel()

	state := newTestStack(t, nil)

	t.Run("no_delete_changes_output_and_etag", func(t *testing.T) {

		t.Parallel()

		req1 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate",
			strings.NewReader(`{"vendor":"cisco","objects":["192.0.2.0/24"]}`))
		req1.Header.Set("Accept", "text/plain")
		rec1 := httptest.NewRecorder()
		state.handler.ServeHTTP(rec1, req1)

		req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate",
			strings.NewReader(`{"vendor":"cisco","objects":["192.0.2.0/24"],"no_delete":true}`))
		req2.Header.Set("Accept", "text/plain")
		req2.Header.Set("If-None-Match", rec1.Header().Get("ETag"))
		rec2 := httptest.NewRecorder()
		state.handler.ServeHTTP(rec2, req2)

		if rec2.Code != http.StatusOK || rec2.Header().Get("ETag") == rec1.Header().Get("ETag") {
			t.Fatalf("no_delete ETag collision or status error: code=%d etag1=%s etag2=%s", rec2.Code, rec1.Header().Get("ETag"), rec2.Header().Get("ETag"))
		}

		if strings.Contains(rec2.Body.String(), "no ip prefix-list") {
			t.Fatalf("no_delete=true still emitted delete line:\n%s", rec2.Body.String())
		}
	})

	t.Run("fail_on_missing_returns_404_not_found", func(t *testing.T) {

		t.Parallel()

		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate",
			strings.NewReader(`{"vendor":"cisco","objects":["AS-NO-SUCH-OBJECT"],"fail_on_missing":true}`))
		rec := httptest.NewRecorder()
		state.handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "not_found") {
			t.Fatalf("fail_on_missing: code=%d body=%s, want 404 not_found", rec.Code, rec.Body.String())
		}
	})
}

// Keep io import referenced cleanly across test helpers.
var _ = io.Discard

func TestConditionalGeneration(t *testing.T) {

	t.Parallel()

	for _, test := range []struct {
		name, method string
		status       int
	}{
		{"read", http.MethodGet, http.StatusNotModified},
		{"headers", http.MethodHead, http.StatusNotModified},
		{"post", http.MethodPost, http.StatusPreconditionFailed},
		{"missing", http.MethodPost, http.StatusNotFound},
		{"disappeared", http.MethodPost, http.StatusNotFound},
		{"limit", http.MethodPost, http.StatusUnprocessableEntity},
	} {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			state := newTestStack(t, nil)
			if test.name == "disappeared" {
				state.server.SetFixture("", "!iAS-OTHER,1", "AS20597")
			}

			send := func(condition string, check bool) *httptest.ResponseRecorder {

				path := "/v1/prefix-lists/cisco/AS-ELTEL"
				body := ""
				if test.method == http.MethodPost {
					path = "/v1/generate"
					objects := `"AS-ELTEL"`
					extra := ""
					if test.status == http.StatusNotFound {
						objects += `,"AS-OTHER"`
						if check || test.name == "disappeared" {
							extra = `,"fail_on_missing":true`
						}
					}

					if check && test.name == "limit" {
						extra = `,"max_prefixes":1`
					}

					body = `{"objects":[` + objects + `]` + extra + `}`
				}

				req := httptest.NewRequestWithContext(t.Context(), test.method, path, strings.NewReader(body))
				req.Header.Set("If-None-Match", condition)
				if test.name == "disappeared" && check {
					req.Header.Set("Cache-Control", "no-cache")
				}

				rec := httptest.NewRecorder()
				state.handler.ServeHTTP(rec, req)
				return rec
			}
			first := send("", false)
			tag := first.Header().Get("ETag")
			if first.Code != http.StatusOK || tag == "" {
				t.Fatalf("warmup %d %s", first.Code, first.Body.String())
			}

			if test.name == "disappeared" {
				state.server.SetFaults(irrdtest.FaultConfig{ErrorReplies: map[string]string{"!iAS-OTHER,1": "D"}})
			}

			for _, condition := range []string{tag, "*", ""} {
				want := test.status
				if condition == "" && (want == 304 || want == 412) {
					want = http.StatusOK
				}

				rec := send(condition, true)
				if rec.Code != want || ((want == 304 || want == 412) && rec.Body.Len() != 0) {
					t.Errorf("condition %q: status %d want %d, body %s", condition, rec.Code, want, rec.Body.String())
				}
			}
		})
	}
}

func TestStrictRootOutcomes(t *testing.T) {

	t.Parallel()
	const strict = `{"objects":["AS-ELTEL","AS101"],"fail_on_missing":true}`
	for _, test := range []struct {
		name, query, body string
		status            int
	}{
		{"direct", "", strict, 404},
		{"nested", "", `{"objects":["AS-ELTEL","AS-MIX"],"fail_on_missing":true}`, 200},
		{"empty set", "", `{"objects":["AS-ELTEL","AS-EMPTY"],"fail_on_missing":true}`, 404},
		{"batch", "", `{"requests":[` + strict + `]}`, 200},
		{"bad bool", "rpki_drop_invalid=tru", "", 400},
		{"duplicate", "fail_on_missing=true&fail_on_missing=false", "", 400},
		{"alias", "unknown_origin=keep&unknown_origin_policy=drop", "", 400},
		{"strict get", "fail_on_missing=true", "", 404},
	} {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			state := newTestStack(t, nil)
			state.server.SetFixture("", "!iAS-MIX,1", "AS101", "AS20597")
			state.server.SetFixture("", "!iAS-EMPTY,1")
			method, path := http.MethodPost, "/v1/generate"
			if test.query != "" {
				method, path = http.MethodGet, "/v1/prefix-lists/cisco/AS101?"+test.query
			}

			if test.name == "batch" {
				path += "/batch"
			}

			rec := httptest.NewRecorder()
			state.handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(test.body)))
			if rec.Code != test.status || (test.name == "batch" && !strings.Contains(rec.Body.String(), "not_found")) {
				t.Errorf("status %d, %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestAuthenticatedReadPrivacy(t *testing.T) {

	t.Parallel()
	for _, header := range []string{"Bearer test-admin-secret", "Bearer invalid"} {
		t.Run(header, func(t *testing.T) {

			t.Parallel()
			state := newTestStack(t, nil)
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/prefix-lists/cisco/AS-ELTEL", http.NoBody)
			request.Header.Set("Authorization", header)
			rec := httptest.NewRecorder()
			state.handler.ServeHTTP(rec, request)
			if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "private") || !strings.Contains(strings.Join(rec.Header().Values("Vary"), ","), "Authorization") {
				t.Fatalf("cache headers %v", rec.Header())
			}
		})
	}
}

func TestOperationalResponsesBypassCaches(t *testing.T) {
	t.Parallel()
	state := newTestStack(t, nil)
	for _, path := range []string{"/healthz", "/readyz", "/v1/info", "/v1/status", "/v1/rpki", "/v1/cache/stats"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody)
		if path == "/v1/cache/stats" {
			req.Header.Set("Authorization", "Bearer test-admin-secret")
		}
		rec := httptest.NewRecorder()
		state.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			t.Errorf("%s returned %d with Cache-Control %q", path, rec.Code, rec.Header().Get("Cache-Control"))
		}
	}
}
