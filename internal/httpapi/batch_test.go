package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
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

	handler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:        cfg,
		Version:       "test",
		BackendStatus: httpapi.NewBackendStatus([]string{"mock"}),
		UIHandler:     uiMux,
	})

	uiReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
	uiRec := httptest.NewRecorder()
	handler.ServeHTTP(uiRec, uiReq)

	if uiRec.Code != http.StatusOK || uiRec.Body.String() != "embedded-ui-ok" {
		t.Fatalf("GET / with UIHandler = (%d, %q), want (200, embedded-ui-ok)", uiRec.Code, uiRec.Body.String())
	}

	apiReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/info", http.NoBody)
	apiRec := httptest.NewRecorder()
	handler.ServeHTTP(apiRec, apiReq)

	if apiRec.Code != http.StatusOK || !strings.Contains(apiRec.Body.String(), "bgpsieved") {
		t.Fatalf("GET /v1/info = (%d, %q), want 200 JSON", apiRec.Code, apiRec.Body.String())
	}
}
