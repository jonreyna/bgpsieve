package obs_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestOTLPPathPrefixTLSAndResourceAttributes(t *testing.T) {

	t.Run("otlp_base_url_with_path_prefix_appends_v1_traces", func(t *testing.T) {
		var hitPath atomic.Value
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitPath.Store(r.URL.Path)
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		}))

		t.Cleanup(collector.Close)

		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL+"/otlp")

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

		if got, _ := hitPath.Load().(string); got != "/otlp/v1/traces" {
			t.Fatalf("OTLP POST path = %q, want /otlp/v1/traces", got)
		}
	})

	t.Run("https_endpoint_uses_tls_and_does_not_force_insecure", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}

		t.Cleanup(func() { _ = ln.Close() })

		firstByteCh := make(chan byte, 1)
		go func() {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}

			defer func() { _ = conn.Close() }()
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			var b [1]byte
			if _, rErr := conn.Read(b[:]); rErr == nil {
				firstByteCh <- b[0]
			}
		}()

		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://"+ln.Addr().String())

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		tp, shutdown, err := obs.InitTracerProvider(ctx, &obs.OTelConfig{ServiceVersion: "1.0.0"})
		if err != nil {
			t.Fatalf("InitTracerProvider: %v", err)
		}

		_, span := tp.Tracer("test").Start(ctx, "tls-check")
		span.End()
		_ = shutdown(ctx)

		select {
		case first := <-firstByteCh:
			// TLS ClientHello starts with record type 0x16; plaintext HTTP would start with 'P' ("POST ").
			if first != 0x16 {
				t.Fatalf("first wire byte = 0x%02x (%q), want 0x16 (TLS ClientHello)", first, first)
			}

		case <-time.After(time.Second):
			t.Fatal("timed out waiting for OTLP HTTPS connection attempt")
		}
	})

	t.Run("otel_service_name_and_resource_attributes_precedence", func(t *testing.T) {
		var mu sync.Mutex
		var bodies [][]byte
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			bodies = append(bodies, b)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))

		t.Cleanup(collector.Close)

		// 1. OTEL_RESOURCE_ATTRIBUTES service.name must NOT be clobbered by default "bgpsieved".
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
		t.Setenv("OTEL_SERVICE_NAME", "")
		t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "service.name=custom-from-attrs")

		ctx := context.Background()
		tp1, shutdown1, err := obs.InitTracerProvider(ctx, &obs.OTelConfig{ServiceVersion: "1.0.0"})
		if err != nil {
			t.Fatalf("InitTracerProvider (resource attrs): %v", err)
		}

		_, s1 := tp1.Tracer("test").Start(ctx, "span-attrs")
		s1.End()
		if sErr := shutdown1(ctx); sErr != nil {
			t.Fatalf("shutdown1: %v", sErr)
		}

		mu.Lock()
		payload1 := bytes.Join(bodies, nil)
		bodies = nil
		mu.Unlock()

		if !bytes.Contains(payload1, []byte("custom-from-attrs")) {
			t.Fatalf("OTLP payload missing service.name from OTEL_RESOURCE_ATTRIBUTES; len=%d", len(payload1))
		}

		if bytes.Contains(payload1, []byte("bgpsieved")) {
			t.Fatal("default 'bgpsieved' clobbered service.name from OTEL_RESOURCE_ATTRIBUTES")
		}

		// 2. OTEL_SERVICE_NAME overrides OTEL_RESOURCE_ATTRIBUTES.
		t.Setenv("OTEL_SERVICE_NAME", "svc-from-env")
		tp2, shutdown2, err := obs.InitTracerProvider(ctx, &obs.OTelConfig{ServiceVersion: "1.0.0"})
		if err != nil {
			t.Fatalf("InitTracerProvider (OTEL_SERVICE_NAME): %v", err)
		}

		_, s2 := tp2.Tracer("test").Start(ctx, "span-env")
		s2.End()
		if err := shutdown2(ctx); err != nil {
			t.Fatalf("shutdown2: %v", err)
		}

		mu.Lock()
		payload2 := bytes.Join(bodies, nil)
		mu.Unlock()

		if !bytes.Contains(payload2, []byte("svc-from-env")) {
			t.Fatalf("OTLP payload missing service.name from OTEL_SERVICE_NAME; len=%d", len(payload2))
		}
	})
}
