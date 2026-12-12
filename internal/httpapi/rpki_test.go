package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	stdprometheus "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/internal/obs"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func newRPKITestHandler(t *testing.T, rpkiCfg *config.RPKI, nowFn func() time.Time) (http.Handler, *httpapi.RPKIStore, *stdprometheus.Registry) {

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

	srv.SetFixture("", "!iAS-CUST,1", "AS100", "AS200")
	srv.SetFixture("", "!gas100", "192.0.2.0/24", "203.0.113.0/24")
	srv.SetFixture("", "!gas200", "198.51.100.0/24")

	cfg := config.Default()
	cfg.IRRd.DefaultBackend = "local"
	cfg.IRRd.Backends = map[string]string{"local": srv.Addr()}
	cfg.Limits.RateLimitRPMPerIP = 0
	cfg.Limits.NoCacheLimitRPMPerIP = 0
	if rpkiCfg != nil {
		cfg.RPKI = *rpkiCfg
	}

	promReg := stdprometheus.NewRegistry()
	metrics := obs.ServiceMetricsPrometheus(promReg)
	logger := slog.New(slog.DiscardHandler)

	var mgr *httpapi.RPKIStore
	if rpkiCfg != nil {
		mgr = httpapi.NewRPKIStore(&cfg.RPKI, &httpapi.RPKIStoreOptions{
			Metrics: metrics,
			Logger:  logger,
			Version: "test",
			Now:     nowFn,
		})
	}

	cache := httpapi.NewMemoryCache(64, 5*time.Minute, 30*time.Minute)
	exp := httpapi.ExpanderMiddlewareCache(cache, &httpapi.CacheMiddlewareOptions{
		TTL:      5 * time.Minute,
		StaleTTL: 30 * time.Minute,
		Metrics:  metrics,
		Logger:   logger,
	})(bgpsieve.NewExpander(pool))

	reg := format.DefaultRegistry()
	ready := new(atomic.Bool)
	ready.Store(true)

	handler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:        cfg,
		Version:       "test",
		Registry:      reg,
		Expander:      exp,
		Transformer:   bgpsieve.DefaultTransformer(),
		Renderer:      bgpsieve.NewRenderer(reg),
		Cache:         cache,
		BackendStatus: httpapi.NewBackendStatus([]string{"local"}),
		RPKIStore:     mgr,
		Metrics:       metrics,
		Logger:        logger,
		Ready:         ready,
	})

	return handler, mgr, promReg
}

func TestHTTPAPIRPKIStatusPruningETagAndStale(t *testing.T) {

	t.Parallel()

	t.Run("disabled_server_reports_status_and_rejects_pruning", func(t *testing.T) {

		t.Parallel()

		handler, _, _ := newRPKITestHandler(t, nil, nil)

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/rpki", http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/rpki status = %d, want 200", rec.Code)
		}

		var state httpapi.RPKIStatus
		if err := json.NewDecoder(rec.Body).Decode(&state); err != nil {
			t.Fatalf("decode /v1/rpki: %v", err)
		}

		if state.Enabled || state.Loaded || state.SourceType != "none" {
			t.Fatalf("unexpected disabled /v1/rpki: %+v", state)
		}

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["AS-CUST"],"rpki_drop_invalid":true}`))
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /v1/generate disabled RPKI status = %d, want 400: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("enabled_url_slurm_etag_failed_refresh_stale_and_metrics", func(t *testing.T) {

		t.Parallel()

		baseTime := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		var clock atomic.Pointer[time.Time]
		clock.Store(&baseTime)
		nowFn := func() time.Time { return *clock.Load() }

		var upstreamMode atomic.Int32 // 0=v1, 1=error500, 2=v2
		vrpSrv := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {

			switch upstreamMode.Load() {
			case 1:
				writer.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(writer, "upstream exploded")

			case 2:
				// v2 makes 198.51.100.0/24 valid for AS200 too.
				_, _ = fmt.Fprintf(writer, `{"metadata":{"generated":%d},"roas":[
					{"prefix":"192.0.2.0/24","maxLength":24,"asn":"AS100"},
					{"prefix":"198.51.100.0/24","maxLength":24,"asn":"AS200"}
				]}`, nowFn().Unix())

			default:
				// v1 makes 192.0.2.0/24 valid for AS100 and 198.51.100.0/24 invalid for AS200.
				_, _ = fmt.Fprintf(writer, `{"metadata":{"generated":%d},"roas":[
					{"prefix":"192.0.2.0/24","maxLength":24,"asn":"AS100"},
					{"prefix":"198.51.100.0/24","maxLength":24,"asn":"AS100"}
				]}`, nowFn().Unix())
			}
		}))
		t.Cleanup(vrpSrv.Close)

		// SLURM adds an assertion for an unrelated prefix so we verify slurm_added telemetry.
		slurmPath := filepath.Join(t.TempDir(), "local.slurm")
		if err := os.WriteFile(slurmPath, []byte(`{
			"slurmVersion": 1,
			"validationOutputFilters": {"prefixFilters": [], "bgpsecFilters": []},
			"locallyAddedAssertions": {
				"prefixAssertions": [{"asn": 64500, "prefix": "198.18.0.0/24", "maxPrefixLength": 24}],
				"bgpsecAssertions": []
			}
		}`), 0o600); err != nil {
			t.Fatalf("write slurm: %v", err)
		}

		rpkiCfg := &config.RPKI{
			VRPsURL:         vrpSrv.URL,
			SLURMPath:       slurmPath,
			RefreshInterval: time.Hour,
			MaxAge:          2 * time.Hour,
			MaxBytes:        1 << 20,
			MaxVRPs:         1000,
		}

		httpHandler, mgr, promReg := newRPKITestHandler(t, rpkiCfg, nowFn)
		if err := mgr.Refresh(context.Background()); err != nil {
			t.Fatalf("initial Refresh: %v", err)
		}

		const unsafeRequest = `{"objects":["AS-CUST"],"hyperaggregate":true,"rpki_drop_invalid":true}`
		for _, test := range []struct {
			name, body string
			status     int
		}{
			{"/v1/generate", unsafeRequest, http.StatusBadRequest},
			{"/v1/generate/batch", `{"requests":[` + unsafeRequest + `]}`, http.StatusOK},
		} {
			rec := httptest.NewRecorder()
			httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, test.name, strings.NewReader(test.body)))
			if rec.Code != test.status || !strings.Contains(rec.Body.String(), "hyperaggregate") || strings.Contains(rec.Body.String(), "permit ") {
				t.Errorf("%s returned %d %s", test.name, rec.Code, rec.Body.String())
			}
		}

		// SSRF guard: client-supplied rpki_vrps field must be rejected with 400.
		rec := httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate",
			strings.NewReader(`{"objects":["AS-CUST"],"rpki_vrps":"http://169.254.169.254/latest"}`)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("request-supplied rpki_vrps status = %d, want 400", rec.Code)
		}

		// Generate with rpki_drop_invalid: true -> drops 198.51.100.0/24, keeps 192.0.2.0/24 & 203.0.113.0/24.
		rec = httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate",
			strings.NewReader(`{"objects":["AS-CUST"],"vendor":"cisco","rpki_drop_invalid":true}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /v1/generate v1 status = %d: %s", rec.Code, rec.Body.String())
		}

		etagV1 := rec.Header().Get("ETag")
		var envV1 httpapi.GenerateResponse
		if err := json.NewDecoder(rec.Body).Decode(&envV1); err != nil {
			t.Fatalf("decode generate v1: %v", err)
		}

		if strings.Contains(envV1.Config, "198.51.100.0/24") || !strings.Contains(envV1.Config, "192.0.2.0/24") || !strings.Contains(envV1.Config, "203.0.113.0/24") {
			t.Fatalf("unexpected v1 pruned config:\n%s", envV1.Config)
		}

		if envV1.Stats.RPKIValid != 1 || envV1.Stats.RPKINotFound != 1 || envV1.Stats.RPKIDroppedInvalid != 1 {
			t.Fatalf("unexpected v1 RPKI stats: %+v", envV1.Stats)
		}

		// Convenience GET endpoint also supports rpki_drop_invalid=true.
		rec = httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/prefix-lists/cisco/AS-CUST?rpki_drop_invalid=true", http.NoBody))
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "198.51.100.0/24") {
			t.Fatalf("GET convenience pruning failed: code=%d body=%s", rec.Code, rec.Body.String())
		}

		// Failed refresh retains the previously loaded v1 table!
		upstreamMode.Store(1)
		if err := mgr.Refresh(context.Background()); err == nil {
			t.Fatal("expected Refresh error on HTTP 500")
		}

		rec = httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate",
			strings.NewReader(`{"objects":["AS-CUST"],"vendor":"cisco","rpki_drop_invalid":true}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("request after failed refresh should still use last-good table: code=%d body=%s", rec.Code, rec.Body.String())
		}

		// Refresh to v2 -> ETag changes and 198.51.100.0/24 is now Valid.
		upstreamMode.Store(2)
		if err := mgr.Refresh(context.Background()); err != nil {
			t.Fatalf("v2 Refresh: %v", err)
		}

		rec = httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate",
			strings.NewReader(`{"objects":["AS-CUST"],"vendor":"cisco","rpki_drop_invalid":true}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /v1/generate v2 status = %d: %s", rec.Code, rec.Body.String())
		}

		if etagV2 := rec.Header().Get("ETag"); etagV2 == etagV1 {
			t.Fatalf("ETag did not change after VRP refresh: %s", etagV2)
		}

		if !strings.Contains(rec.Body.String(), "198.51.100.0/24") {
			t.Fatalf("expected 198.51.100.0/24 to be Valid in v2: %s", rec.Body.String())
		}

		// Check /v1/rpki and /v1/status telemetry.
		rec = httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/rpki", http.NoBody))
		var status httpapi.RPKIStatus
		if err := json.NewDecoder(rec.Body).Decode(&status); err != nil {
			t.Fatalf("decode /v1/rpki: %v", err)
		}

		if !status.Enabled || !status.Loaded || status.Stale || status.SourceType != "url" || status.VRPCount != 3 ||
			status.SLURMAdded != 1 || status.RefreshCount != 2 || status.RefreshErrors != 1 {
			t.Fatalf("unexpected /v1/rpki status: %+v", status)
		}

		rec = httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/status", http.NoBody))
		var statusPayload map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&statusPayload); err != nil {
			t.Fatalf("decode /v1/status: %v", err)
		}

		if _, ok := statusPayload["rpki"]; !ok {
			t.Fatalf("/v1/status missing rpki section: %+v", statusPayload)
		}

		// Verify Prometheus metrics are registered and populated (vrps + age + refresh{ok} + refresh{error} = 4 series).
		metricsCount, err := testutil.GatherAndCount(promReg, "bgpsieve_rpki_vrps", "bgpsieve_rpki_age_seconds", "bgpsieve_rpki_refresh_total")
		if err != nil || metricsCount != 4 {
			t.Fatalf("GatherAndCount RPKI metrics = %d, err=%v, want 4", metricsCount, err)
		}

		// Advance clock past max_age -> stale -> 503 rpki_stale.
		expired := baseTime.Add(3 * time.Hour)
		clock.Store(&expired)

		rec = httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate",
			strings.NewReader(`{"objects":["AS-CUST"],"rpki_drop_invalid":true}`)))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "#rpki_stale") {
			t.Fatalf("stale generate response = %d %s, want 503 rpki_stale", rec.Code, rec.Body.String())
		}

		// Batch item also reports 503 rpki_stale cleanly.
		rec = httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate/batch",
			strings.NewReader(`{"requests":[{"objects":["AS-CUST"],"rpki_drop_invalid":true}]}`)))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "#rpki_stale") {
			t.Fatalf("stale batch response = %d %s, want 200 with rpki_stale item error", rec.Code, rec.Body.String())
		}
	})
}

func TestRPKIManagerConcurrentAtomicSwap(t *testing.T) {

	t.Parallel()

	nowUnixSec := time.Now().UTC().Unix()
	// Dataset A: AS100 valid for 192.0.2.0/24; AS200 invalid for 198.51.100.0/24 (and 203.0.113.0/24 invalid for AS100).
	datasetA := fmt.Sprintf(`{"metadata":{"generated":%d},"roas":[
		{"prefix":"192.0.2.0/24","maxLength":24,"asn":100},
		{"prefix":"198.51.100.0/24","maxLength":24,"asn":999},
		{"prefix":"203.0.113.0/24","maxLength":24,"asn":999}
	]}`, nowUnixSec)
	// Dataset B: AS200 valid for 198.51.100.0/24; AS100 invalid for 192.0.2.0/24 and 203.0.113.0/24.
	datasetB := fmt.Sprintf(`{"metadata":{"generated":%d},"roas":[
		{"prefix":"192.0.2.0/24","maxLength":24,"asn":999},
		{"prefix":"198.51.100.0/24","maxLength":24,"asn":200},
		{"prefix":"203.0.113.0/24","maxLength":24,"asn":999}
	]}`, nowUnixSec)

	var toggle atomic.Bool
	vrpSrv := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {

		if toggle.Swap(!toggle.Load()) {
			_, _ = io.WriteString(writer, datasetB)
			return
		}

		_, _ = io.WriteString(writer, datasetA)
	}))
	t.Cleanup(vrpSrv.Close)

	rpkiCfg := &config.RPKI{
		VRPsURL:         vrpSrv.URL,
		RefreshInterval: 5 * time.Millisecond,
		MaxAge:          24 * time.Hour,
		MaxBytes:        1 << 20,
		MaxVRPs:         1000,
	}

	handler, mgr, _ := newRPKITestHandler(t, rpkiCfg, nil)
	if err := mgr.Refresh(context.Background()); err != nil {
		t.Fatalf("initial Refresh: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := mgr.Start(ctx)
	t.Cleanup(func() {
		cancel()
		<-done
	})

	body := []byte(`{"objects":["AS-CUST"],"vendor":"cisco","rpki_drop_invalid":true}`)
	var group sync.WaitGroup
	errCh := make(chan error, 8)

	for range 8 {
		group.Go(func() {

			for range 25 {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate", bytes.NewReader(body)))
				if rec.Code != http.StatusOK {
					errCh <- fmt.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
					return
				}

				var env httpapi.GenerateResponse
				if err := json.NewDecoder(rec.Body).Decode(&env); err != nil {
					errCh <- fmt.Errorf("decode response: %w", err)
					return
				}

				hasA := strings.Contains(env.Config, "192.0.2.0/24")
				hasB := strings.Contains(env.Config, "198.51.100.0/24")
				if hasA == hasB {
					errCh <- fmt.Errorf("observed non-atomic VRP view (hasA=%v hasB=%v):\n%s", hasA, hasB, env.Config)
					return
				}
			}
		})
	}

	group.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
}

func TestValidatorIdentity(t *testing.T) {

	t.Parallel()
	const original = `{"prefix":"192.0.2.0/24","maxLength":24,"asn":100}`
	for _, test := range []struct {
		name, records       string
		restart, fail, same bool
	}{
		{"unchanged", original, false, false, true},
		{"empty", "", false, true, true},
		{"restart", strings.Replace(original, "100", "200", 1), true, false, false},
	} {

		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			path := filepath.Join(t.TempDir(), "export.json")
			cfg := &config.RPKI{VRPsPath: path, MaxAge: time.Hour, MaxBytes: 1 << 20, MaxVRPs: 20}
			write := func(records string) {

				t.Helper()
				body := fmt.Sprintf(`{"metadata":{"generated":%d},"roas":[%s]}`, time.Now().Unix(), records)
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(original)
			store := httpapi.NewRPKIStore(cfg, nil)
			if err := store.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}

			_, first, err := store.Table()
			if err != nil {
				t.Fatal(err)
			}

			write(test.records)
			active := store
			if test.restart {
				active = httpapi.NewRPKIStore(cfg, nil)
			}

			if refreshErr := active.Refresh(t.Context()); (refreshErr != nil) != test.fail {
				t.Errorf("refresh error %v", refreshErr)
			}

			_, id, tableErr := active.Table()
			if tableErr != nil || (id == first) != test.same {
				t.Errorf("identity %v vs %v, err %v", id, first, tableErr)
			}
		})
	}
}
