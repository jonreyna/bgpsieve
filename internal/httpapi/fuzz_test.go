package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func FuzzHTTPGenerateRequest(f *testing.F) {

	f.Add([]byte(`{"objects":["192.0.2.0/24"]}`))
	f.Add([]byte(`{"vendor":"juniper","generation":"eacl","objects":["AS-ELTEL"],"aggregate":true}`))
	f.Add([]byte(`{"backend":"169.254.169.254:43","objects":["AS-ELTEL"]}`))
	f.Add([]byte(`{"objects":["AS-ELTEL\r\n!q"]}`))
	f.Add([]byte(`{"objects":["0.0.0.0/0^0-32"]}`))
	f.Add([]byte(`{"vendor":"format","custom_format":"%n/%l%z","objects":["192.0.2.0/24"]}`))
	f.Add([]byte(`not-json`))

	srv, err := irrdtest.NewServer()
	if err != nil {
		f.Fatalf("start mock irrd: %v", err)
	}

	pool := irrd.NewPool(&irrd.PoolConfig{DialTimeout: time.Second})
	f.Cleanup(func() {
		_ = pool.Close()
		_ = srv.Close()
	})

	srv.SetFixture("", "!iAS-ELTEL,1", "AS20597")
	srv.SetFixture("", "!gas20597", "81.9.0.0/24")

	cfg := config.Default()
	cfg.IRRd.DefaultBackend = "local"
	cfg.IRRd.Backends = map[string]string{"local": srv.Addr()}
	cfg.Limits.RateLimitRPMPerIP = 0
	cfg.Limits.NoCacheLimitRPMPerIP = 0
	cfg.Limits.MaxExpandedRangePrefixes = 256

	handler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:        cfg,
		Version:       "fuzz",
		Registry:      format.DefaultRegistry(),
		Expander:      bgpsieve.NewExpander(pool),
		Transformer:   bgpsieve.DefaultTransformer(),
		Renderer:      bgpsieve.NewRenderer(format.DefaultRegistry()),
		BackendStatus: httpapi.NewBackendStatusTracker([]string{"local"}),
	})

	f.Fuzz(func(t *testing.T, payload []byte) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code < 200 || rec.Code >= 600 {
			t.Fatalf("invalid HTTP status %d", rec.Code)
		}

		body := rec.Body.String()
		if strings.Contains(body, "goroutine ") || strings.Contains(body, "runtime/panic") {
			t.Fatalf("leaked stack trace in response: %s", body)
		}

		if rec.Code != http.StatusNotModified && !json.Valid(rec.Body.Bytes()) {
			t.Fatalf("non-JSON response for status %d: %q", rec.Code, body)
		}
	})
}
