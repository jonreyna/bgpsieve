package obs_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/jonreyna/bgpsieve/internal/obs"
)

func TestGCPLoggerSeverityAndCloudTraceCorrelation(t *testing.T) {

	t.Setenv("GOOGLE_CLOUD_PROJECT", "demo-proj-123")

	var buf bytes.Buffer
	lvl := new(slog.LevelVar)
	lvl.Set(slog.LevelDebug)

	logger, err := obs.NewLogger(&buf, "gcp_json", lvl)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}

	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	ctx, span := tp.Tracer("test").Start(context.Background(), "op")
	logger.WarnContext(ctx, "rate limited", slog.String("client", "test"))
	span.End()

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("unmarshal log: %v; raw=%s", err, buf.String())
	}

	if got := rec["severity"]; got != "WARNING" {
		t.Fatalf("severity = %v, want WARNING", got)
	}

	if got := rec["message"]; got != "rate limited" {
		t.Fatalf("message = %v, want 'rate limited'", got)
	}

	traceField, _ := rec["logging.googleapis.com/trace"].(string)
	if !strings.HasPrefix(traceField, "projects/demo-proj-123/traces/") {
		t.Fatalf("logging.googleapis.com/trace = %q, want projects/demo-proj-123/traces/<id>", traceField)
	}

	if spanID, _ := rec["logging.googleapis.com/spanId"].(string); spanID == "" {
		t.Fatal("logging.googleapis.com/spanId missing")
	}

	if _, ok := rec["logging.googleapis.com/trace_sampled"].(bool); !ok {
		t.Fatal("logging.googleapis.com/trace_sampled missing or not bool")
	}
}

func TestOTLPBaseURLAppendsV1TracesPath(t *testing.T) {

	var hitPath atomic.Value
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitPath.Store(r.URL.Path)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))

	t.Cleanup(collector.Close)

	// Pass bare base URL (no /v1/traces suffix) via OTEL_EXPORTER_OTLP_TRACES_ENDPOINT.
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", collector.URL)

	ctx := context.Background()
	tp, shutdown, err := obs.InitTracerProvider(ctx, &obs.OTelConfig{ServiceVersion: "test"})
	if err != nil {
		t.Fatalf("InitTracerProvider: %v", err)
	}

	_, span := tp.Tracer("test").Start(ctx, "hello")
	span.End()

	if err := shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	if got, _ := hitPath.Load().(string); got != "/v1/traces" {
		t.Fatalf("OTLP POST path = %q, want /v1/traces", got)
	}
}
