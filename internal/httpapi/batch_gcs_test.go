package httpapi_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/radix"
)

func TestBatchGenerateEndpoint(t *testing.T) {

	t.Parallel()

	stack := newTestStack(t, func(cfg *config.Config) {
		cfg.Limits.MaxBatchUnauth = 3
		cfg.Security.AdminToken = "batch-secret"
	})

	t.Run("multi_vendor_shared_expansion_and_partial_error", func(t *testing.T) {
		t.Parallel()
		body := `{
			"requests": [
				{"vendor": "cisco", "name": "PEER-V4", "objects": ["AS20597"], "aggregate": true},
				{"vendor": "juniper", "generation": "eacl", "name": "PEER-J", "objects": ["AS20597"], "aggregate": true},
				{"vendor": "unknown-vendor", "objects": ["AS20597"]}
			]
		}`

		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate/batch", strings.NewReader(body))
		rec := httptest.NewRecorder()
		stack.handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}

		var resp httpapi.BatchResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal batch response: %v", err)
		}

		if len(resp.Results) != 3 {
			t.Fatalf("results len = %d, want 3", len(resp.Results))
		}

		if resp.Results[0].Error != nil || resp.Results[0].Result == nil {
			t.Fatalf("item 0 failed unexpectedly: %+v", resp.Results[0])
		}

		if !strings.Contains(resp.Results[0].Result.Config, "ip prefix-list PEER-V4") {
			t.Fatalf("item 0 config unexpected: %s", resp.Results[0].Result.Config)
		}

		if resp.Results[1].Error != nil || resp.Results[1].Result == nil {
			t.Fatalf("item 1 failed unexpectedly: %+v", resp.Results[1])
		}

		if !strings.Contains(resp.Results[1].Result.Config, "policy-statement PEER-J") {
			t.Fatalf("item 1 config unexpected: %s", resp.Results[1].Result.Config)
		}

		if resp.Results[2].Error == nil || resp.Results[2].Error.Status != http.StatusBadRequest {
			t.Fatalf("item 2 expected 400 problem, got %+v", resp.Results[2])
		}
	})

	t.Run("empty_batch_rejected", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate/batch", strings.NewReader(`{"requests":[]}`))
		rec := httptest.NewRecorder()
		stack.handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("unauth_batch_limit_enforced_and_admin_elevated", func(t *testing.T) {
		t.Parallel()
		items := make([]httpapi.GenerateRequest, 4)
		for i := range items {
			items[i] = httpapi.GenerateRequest{
				Vendor:  "cisco",
				Name:    "B",
				Objects: []string{"192.0.2.0/24"},
			}
		}

		payload, err := json.Marshal(httpapi.BatchRequest{Requests: items})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}

		// Unauthenticated caller hits 422 because MaxBatchUnauth=3.
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate/batch", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		stack.handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("unauth status = %d, want 422; body=%s", rec.Code, rec.Body.String())
		}

		// Admin caller succeeds up to elevated cap (50).
		adminReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate/batch", bytes.NewReader(payload))
		adminReq.Header.Set("Authorization", "Bearer batch-secret")
		adminRec := httptest.NewRecorder()
		stack.handler.ServeHTTP(adminRec, adminReq)

		if adminRec.Code != http.StatusOK {
			t.Fatalf("admin status = %d, want 200; body=%s", adminRec.Code, adminRec.Body.String())
		}
	})

	t.Run("trailing_json_rejected", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequestWithContext(
			context.Background(),
			http.MethodPost,
			"/v1/generate/batch",
			strings.NewReader(`{"requests":[{"objects":["192.0.2.0/24"]}]} {"extra":1}`),
		)

		rec := httptest.NewRecorder()
		stack.handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})
}

func TestRobotsTxtAndPublicCacheControl(t *testing.T) {

	t.Parallel()

	stack := newTestStack(t, nil)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/robots.txt", http.NoBody)
	rec := httptest.NewRecorder()
	stack.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("/robots.txt status = %d, want 200", rec.Code)
	}

	if !strings.Contains(rec.Body.String(), "Disallow: /v1/") {
		t.Fatalf("/robots.txt body unexpected: %q", rec.Body.String())
	}

	getReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/prefix-lists/cisco/AS20597", http.NoBody)
	getRec := httptest.NewRecorder()
	stack.handler.ServeHTTP(getRec, getReq)

	if getRec.Code != http.StatusOK {
		t.Fatalf("GET prefix-list status = %d, want 200", getRec.Code)
	}

	if cc := getRec.Header().Get("Cache-Control"); !strings.Contains(cc, "max-age=600") {
		t.Fatalf("GET Cache-Control = %q, want public max-age=600", cc)
	}
}

func TestRawSnapshotGzipRoundTrip(t *testing.T) {

	t.Parallel()

	v4 := radix.NewTree(false)
	v4.Insert(netip.MustParsePrefix("198.51.100.0/24"))
	v4.Insert(netip.MustParsePrefix("203.0.113.0/24"))

	v6 := radix.NewTree(true)
	v6.Insert(netip.MustParsePrefix("2001:db8::/32"))

	asns := asn.NewSet()
	asns.Add(20597)
	asns.Add(65536)

	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	orig := &httpapi.CachedExpansion{
		Raw: &bgpsieve.RawResult{
			V4:           v4,
			V6:           v6,
			ASNs:         asns,
			IRRdQueries:  3,
			IRRdDuration: 42 * time.Millisecond,
		},
		Revision:   "rev-abc123",
		StoredAt:   now,
		ExpiresAt:  now.Add(20 * time.Minute),
		StaleUntil: now.Add(2 * time.Hour),
		Backend:    "ntt",
		Objects:    []string{"AS-ELTEL"},
	}

	snap := httpapi.SnapshotFromCached(orig)
	blob, err := snap.MarshalGzip()
	if err != nil {
		t.Fatalf("MarshalGzip: %v", err)
	}

	decoded, err := httpapi.UnmarshalGzipSnapshot(blob, 1<<20)
	if err != nil {
		t.Fatalf("UnmarshalGzipSnapshot: %v", err)
	}

	restored := decoded.ToCachedExpansion()
	if restored.Revision == "" || restored.Backend != orig.Backend {
		t.Fatalf("metadata mismatch: got %+v", restored)
	}

	if restored.Raw.V4.Len() != 2 || restored.Raw.V6.Len() != 1 || restored.Raw.ASNs.Len() != 2 {
		t.Fatalf("counts mismatch: v4=%d v6=%d asns=%d", restored.Raw.V4.Len(), restored.Raw.V6.Len(), restored.Raw.ASNs.Len())
	}

	if !restored.Raw.ASNs.Contains(20597) || !restored.Raw.ASNs.Contains(65536) {
		t.Fatal("restored ASNs missing expected values")
	}

	// Verify decompressed size cap protects against oversized payloads.
	if _, err := httpapi.UnmarshalGzipSnapshot(blob, 16); err == nil {
		t.Fatal("expected error when snapshot exceeds maxBytes")
	}

	// Verify unsupported schema version is rejected.
	var badBuf bytes.Buffer
	gz := gzip.NewWriter(&badBuf)
	_, _ = gz.Write([]byte(`{"version":99}`))
	_ = gz.Close()
	if _, err := httpapi.UnmarshalGzipSnapshot(badBuf.Bytes(), 1024); err == nil {
		t.Fatal("expected error for unsupported snapshot version")
	}
}

func TestGCSCacheAndLayeredCacheRoundTrip(t *testing.T) {

	t.Parallel()

	var (
		mu          sync.Mutex
		objects     = make(map[string][]byte)
		tokenCalls  atomic.Int32
		uploadCalls atomic.Int32
	)

	metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "missing Metadata-Flavor", http.StatusForbidden)
			return
		}

		tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"test-gcs-token","expires_in":3600}`)
	}))

	t.Cleanup(metaSrv.Close)

	gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-gcs-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		switch r.Method {
		case http.MethodPost:
			uploadCalls.Add(1)
			name := r.URL.Query().Get("name")
			data, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			mu.Lock()
			objects[name] = data
			mu.Unlock()

			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"name":"`+name+`"}`)

		case http.MethodGet:
			if r.URL.Path == "/storage/v1/b/test-bucket/o" {
				prefix := r.URL.Query().Get("prefix")
				mu.Lock()
				var items []map[string]string
				for k := range objects {
					if strings.HasPrefix(k, prefix) {
						items = append(items, map[string]string{"name": k})
					}
				}

				mu.Unlock()

				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
				return
			}

			rawName := strings.TrimPrefix(r.URL.EscapedPath(), "/storage/v1/b/test-bucket/o/")
			name, err := url.PathUnescape(rawName)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			mu.Lock()
			data, ok := objects[name]
			mu.Unlock()

			if !ok {
				http.NotFound(w, r)
				return
			}

			w.Header().Set("Content-Type", "application/gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)

		case http.MethodDelete:
			rawName := strings.TrimPrefix(r.URL.EscapedPath(), "/storage/v1/b/test-bucket/o/")
			name, err := url.PathUnescape(rawName)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			mu.Lock()
			delete(objects, name)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))

	t.Cleanup(gcsSrv.Close)

	now := time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC)
	nowMu := sync.Mutex{}
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	gcs := httpapi.NewGCSCache(&httpapi.GCSCacheOptions{
		Bucket:           "test-bucket",
		StorageBaseURL:   gcsSrv.URL,
		MetadataTokenURL: metaSrv.URL,
		HTTPClient:       gcsSrv.Client(),
		Logger:           logger,
		Now:              clock,
	})

	ctx := context.Background()
	if _, ok := gcs.Get(ctx, "missing-key"); ok {
		t.Fatal("expected cache miss for absent GCS key")
	}

	v4 := radix.NewTree(false)
	v4.Insert(netip.MustParsePrefix("198.51.100.0/24"))

	entry := &httpapi.CachedExpansion{
		Raw:        &bgpsieve.RawResult{V4: v4, V6: radix.NewTree(true), ASNs: asn.NewSet()},
		Revision:   "rev-gcs-1",
		StoredAt:   now,
		ExpiresAt:  now.Add(20 * time.Minute),
		StaleUntil: now.Add(2 * time.Hour),
		Backend:    "ntt",
		Objects:    []string{"AS20597"},
	}

	// Write via LayeredCache (populates L1 + L2).
	l1 := httpapi.NewMemoryCache(64, 20*time.Minute, 2*time.Hour)
	layered := httpapi.NewLayeredCache(l1, gcs)
	layered.Set(ctx, "key-1", entry)
	layered.WaitL2()

	if uploadCalls.Load() != 1 {
		t.Fatalf("uploadCalls = %d, want 1", uploadCalls.Load())
	}

	// Simulate cold-start instance with empty L1 reading from warm L2 GCS bucket.
	coldL1 := httpapi.NewMemoryCache(64, 20*time.Minute, 2*time.Hour)
	coldLayered := httpapi.NewLayeredCache(coldL1, gcs)

	got, ok := coldLayered.Get(ctx, "key-1")
	if !ok || got == nil {
		t.Fatal("expected cold-start L2 GCS hit")
	}

	if got.Revision == "" || got.Raw.V4.Len() != 1 {
		t.Fatalf("unexpected cold-start entry: %+v", got)
	}

	// L1 must now be backfilled.
	if coldL1.Stats().Entries != 1 {
		t.Fatalf("coldL1 entries = %d, want 1 after backfill", coldL1.Stats().Entries)
	}

	// Token should have been cached across all GCS operations.
	if tokenCalls.Load() != 1 {
		t.Fatalf("tokenCalls = %d, want 1 (token cached)", tokenCalls.Load())
	}

	// Advance clock past StaleUntil and confirm GCS Get treats it as expired.
	nowMu.Lock()
	now = now.Add(3 * time.Hour)
	nowMu.Unlock()

	if _, ok := gcs.Get(ctx, "key-1"); ok {
		t.Fatal("expected expired GCS entry to return cache miss")
	}

	// Invalidate delegates cleanly to both L1 and L2 GCS (1 in L1 + 1 in GCS).
	if removed := coldLayered.Invalidate(ctx, httpapi.CacheFilter{}); removed != 2 {
		t.Fatalf("Invalidate removed = %d, want 2 (L1 + L2 GCS)", removed)
	}

	// Confirm purged object is gone from GCS L2 and cannot be resurrected.
	nowMu.Lock()
	now = time.Date(2026, 11, 22, 15, 5, 0, 0, time.UTC)
	nowMu.Unlock()
	if _, ok := coldLayered.Get(ctx, "key-1"); ok {
		t.Fatal("expected invalidated GCS entry not to resurrect")
	}
}

func TestUIHandlerOptionalMount(t *testing.T) {

	t.Parallel()

	stack := newTestStack(t, nil)

	// When UIHandler is nil (--enable-ui=false), GET / returns 404.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
	rec := httptest.NewRecorder()
	stack.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET / without UIHandler status = %d, want 404", rec.Code)
	}

	// When UIHandler is wired (--enable-ui=true), GET / serves the UI while /v1/* still routes to the API.
	cfg := config.Default()
	cfg.IRRd.Backends = map[string]string{"mock": stack.server.Addr()}
	cfg.IRRd.DefaultBackend = "mock"

	uiMux := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "embedded-ui-ok")
	})

	h := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:        cfg,
		Version:       "test",
		BackendStatus: httpapi.NewBackendStatusTracker([]string{"mock"}),
		UIHandler:     uiMux,
	})

	uiReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
	uiRec := httptest.NewRecorder()
	h.ServeHTTP(uiRec, uiReq)

	if uiRec.Code != http.StatusOK || uiRec.Body.String() != "embedded-ui-ok" {
		t.Fatalf("GET / with UIHandler = (%d, %q), want (200, embedded-ui-ok)", uiRec.Code, uiRec.Body.String())
	}

	apiReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/info", http.NoBody)
	apiRec := httptest.NewRecorder()
	h.ServeHTTP(apiRec, apiReq)

	if apiRec.Code != http.StatusOK || !strings.Contains(apiRec.Body.String(), "bgpsieved") {
		t.Fatalf("GET /v1/info = (%d, %q), want 200 JSON", apiRec.Code, apiRec.Body.String())
	}
}

func TestGCSCacheMetadataTokenSingleflightConcurrency(t *testing.T) {

	t.Parallel()

	var tokenCalls atomic.Int32
	metaEntered := make(chan struct{})
	metaRelease := make(chan struct{})
	var once sync.Once

	metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tokenCalls.Add(1)
		once.Do(func() {
			close(metaEntered)
		})

		<-metaRelease
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-concurrent",
			"expires_in":   3600,
			"token_type":   "Bearer",
		})
	}))

	t.Cleanup(metaSrv.Close)

	gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))

	t.Cleanup(gcsSrv.Close)

	gcs := httpapi.NewGCSCache(&httpapi.GCSCacheOptions{
		Bucket:           "test-bucket",
		StorageBaseURL:   gcsSrv.URL,
		MetadataTokenURL: metaSrv.URL,
		HTTPClient:       gcsSrv.Client(),
	})

	const callers = 10
	var wg sync.WaitGroup
	for i := range callers {
		key := fmt.Sprintf("missing-%d", i)
		wg.Go(func() {
			gcs.Get(context.Background(), key)
		})
	}

	<-metaEntered
	time.Sleep(20 * time.Millisecond)
	close(metaRelease)
	wg.Wait()

	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("concurrent metadata token calls = %d, want 1 (tokenGroup singleflight)", got)
	}
}
