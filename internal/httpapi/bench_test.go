package httpapi_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func BenchmarkHTTPGenerate(b *testing.B) {

	srv, err := irrdtest.NewServer()
	if err != nil {
		b.Fatalf("start mock irrd: %v", err)
	}

	prefixes := make([]string, 0, 500)
	for i := range 500 {
		prefixes = append(prefixes, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}

	srv.SetFixture("", "!gas20597", prefixes...)

	b.Cleanup(func() { _ = srv.Close() })

	newBenchHandler := func(cacheTTL time.Duration) http.Handler {

		cfg := config.Default()
		cfg.IRRd.Backends = map[string]string{"mock": srv.Addr()}
		cfg.IRRd.DefaultBackend = "mock"
		cfg.Limits.RateLimitRPMPerIP = 0
		cfg.Limits.NoCacheLimitRPMPerIP = 0
		cfg.Limits.MaxConcurrentRequests = 0

		pool := irrd.NewPool(&irrd.PoolConfig{
			MaxIdlePerKey: 8,
			MaxTotalConns: 32,
			DialTimeout:   2 * time.Second,
			IOTimeout:     5 * time.Second,
		})

		b.Cleanup(func() { _ = pool.Close() })

		cache := httpapi.NewMemoryCache(256, cacheTTL, cacheTTL*2)
		exp := httpapi.ExpanderMiddlewareCache(cache, &httpapi.CacheMiddlewareOptions{
			TTL:             cacheTTL,
			StaleTTL:        cacheTTL * 2,
			UpstreamTimeout: 5 * time.Second,
		})(bgpsieve.NewExpander(pool))

		ready := new(atomic.Bool)
		ready.Store(true)

		return httpapi.NewHandler(&httpapi.ServerDeps{
			Config:        cfg,
			Version:       "bench",
			Registry:      format.DefaultRegistry(),
			Expander:      exp,
			Transformer:   bgpsieve.DefaultTransformer(),
			Renderer:      bgpsieve.NewRenderer(format.DefaultRegistry()),
			Cache:         cache,
			BackendStatus: httpapi.NewBackendStatus([]string{"mock"}),
			Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
			Ready:         ready,
		})
	}

	payload := []byte(`{"vendor":"cisco","name":"BENCH","objects":["AS20597"],"aggregate":true}`)

	b.Run("cache_hit_text_plain_stream", func(b *testing.B) {

		handler := newBenchHandler(10 * time.Minute)

		// Warm the raw expansion cache.
		warmReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", bytes.NewReader(payload))
		warmReq.Header.Set("Accept", "text/plain")
		warmRec := httptest.NewRecorder()
		handler.ServeHTTP(warmRec, warmReq)
		if warmRec.Code != http.StatusOK {
			b.Fatalf("warmup status = %d", warmRec.Code)
		}

		b.ReportAllocs()
		for b.Loop() {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", bytes.NewReader(payload))
			req.Header.Set("Accept", "text/plain")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("status = %d", rec.Code)
			}
		}
	})

	b.Run("cache_hit_etag_304", func(b *testing.B) {

		httpHandler := newBenchHandler(10 * time.Minute)

		warmReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", bytes.NewReader(payload))
		warmReq.Header.Set("Accept", "text/plain")
		warmRec := httptest.NewRecorder()
		httpHandler.ServeHTTP(warmRec, warmReq)
		etag := warmRec.Header().Get("ETag")
		if etag == "" {
			b.Fatal("missing ETag header")
		}

		b.ReportAllocs()
		for b.Loop() {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", bytes.NewReader(payload))
			req.Header.Set("Accept", "text/plain")
			req.Header.Set("If-None-Match", etag)
			rec := httptest.NewRecorder()
			httpHandler.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotModified {
				b.Fatalf("status = %d, want 304", rec.Code)
			}
		}
	})

	b.Run("cross_vendor_cache_hit_json", func(b *testing.B) {

		header := newBenchHandler(10 * time.Minute)

		// Warm with Cisco, benchmark Juniper rendering from cached raw expansion.
		warmReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", bytes.NewReader(payload))
		warmRec := httptest.NewRecorder()
		header.ServeHTTP(warmRec, warmReq)

		juniperPayload := []byte(`{"vendor":"juniper","generation":"eacl","name":"BENCH","objects":["AS20597"],"aggregate":true}`)

		b.ReportAllocs()
		for b.Loop() {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", bytes.NewReader(juniperPayload))
			rec := httptest.NewRecorder()
			header.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("status = %d", rec.Code)
			}
		}
	})
}
