package webui_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve/docs"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/webui"
)

func TestWebUIRoutesAndSecurityHeaders(t *testing.T) {

	t.Parallel()

	handler, err := webui.NewHandler(docs.OpenAPISpec)
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}

	cases := []struct {
		name        string
		path        string
		wantCode    int
		wantType    string
		wantCache   string
		wantContain []string
	}{
		{
			name:      "playground_index",
			path:      "/",
			wantCode:  http.StatusOK,
			wantType:  "text/html",
			wantCache: "no-cache, no-transform",
			wantContain: []string{
				"Alexandre Snarskii",
				"/static/app.js",
				"/static/styles.css",
				"refresh-status-btn",
				"status-rpki",
				"rpki-options",
				"fail_on_missing",
			},
		},
		{
			name:      "interactive_docs",
			path:      "/docs",
			wantCode:  http.StatusOK,
			wantType:  "text/html",
			wantCache: "no-cache, no-transform",
			wantContain: []string{
				"OpenAPI 3.1",
				"/static/docs.js",
				"Alexandre Snarskii",
			},
		},
		{
			name:      "openapi_yaml",
			path:      "/openapi.yaml",
			wantCode:  http.StatusOK,
			wantType:  "application/yaml",
			wantCache: "public, max-age=3600",
			wantContain: []string{
				"openapi: 3.1.0",
				"/v1/generate:",
				"/v1/generate/batch:",
			},
		},
		{
			name:      "static_app_js",
			path:      "/static/app.js",
			wantCode:  http.StatusOK,
			wantType:  "javascript",
			wantCache: "public, max-age=3600",
			wantContain: []string{
				"/v1/info",
				"/v1/status",
				"/v1/generate",
			},
		},
		{
			name:      "static_styles_css",
			path:      "/static/styles.css",
			wantCode:  http.StatusOK,
			wantType:  "text/css",
			wantCache: "public, max-age=3600",
			wantContain: []string{
				"--accent",
			},
		},
		{
			name:     "unknown_path_404",
			path:     "/does-not-exist",
			wantCode: http.StatusNotFound,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, test.path, http.NoBody)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != test.wantCode {
				t.Fatalf("GET %s status = %d, want %d", test.path, rec.Code, test.wantCode)
			}

			if test.wantCode != http.StatusOK {
				return
			}

			if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, test.wantType) {
				t.Errorf("Content-Type = %q, want substring %q", ct, test.wantType)
			}

			if got := rec.Header().Get("Cache-Control"); got != test.wantCache {
				t.Errorf("Cache-Control = %q, want %q", got, test.wantCache)
			}

			csp := rec.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "script-src 'self'") {
				t.Errorf("strict CSP missing: %q", csp)
			}

			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
			}

			if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
				t.Errorf("X-Frame-Options = %q, want DENY", got)
			}

			body := rec.Body.String()
			for _, sub := range test.wantContain {
				if !strings.Contains(body, sub) {
					t.Errorf("GET %s body missing %q", test.path, sub)
				}
			}
		})
	}
}

func TestWebUINoBackgroundPolling(t *testing.T) {

	t.Parallel()

	handler, err := webui.NewHandler(docs.OpenAPISpec)
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}

	for _, asset := range []string{"/static/app.js", "/static/docs.js"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, asset, http.NoBody)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", asset, rec.Code)
		}

		body := rec.Body.String()
		for _, forbidden := range []string{"setInterval", "EventSource", "WebSocket"} {
			if strings.Contains(body, forbidden) {
				t.Errorf("asset %s contains forbidden background polling API %q", asset, forbidden)
			}
		}
	}
}

// TestWebUICommandPreviewCoversEveryGeneration fails when a vendor offers a
// generation mode that app.js has no case for, because the CLI preview would
// then leave out the mode's flag and show the command for a prefix-list.
func TestWebUICommandPreviewCoversEveryGeneration(t *testing.T) {

	t.Parallel()

	handler, err := webui.NewHandler(docs.OpenAPISpec)
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/static/app.js", http.NoBody)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /static/app.js status = %d, want 200", rec.Code)
	}

	appJS := rec.Body.String()

	var gens []format.Generation
	for _, spec := range format.DefaultRegistry().List() {
		for _, g := range spec.SupportedGenerations {
			// prefix-list is the CLI default and needs no flag.
			if g != format.GenPrefixList && !slices.Contains(gens, g) {
				gens = append(gens, g)
			}
		}
	}

	for _, g := range gens {
		t.Run(string(g), func(t *testing.T) {

			t.Parallel()

			if want := `case "` + string(g) + `":`; !strings.Contains(appJS, want) {
				t.Errorf("app.js generationFlags has no %s", want)
			}
		})
	}
}
