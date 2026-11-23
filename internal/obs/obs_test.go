package obs_test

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
	"sync/atomic"
	"testing"

	"github.com/go-kit/kit/metrics/generic"
	stdprometheus "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/obs"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/radix"
)

func TestTraceContextHandlerAndLoggerFormats(t *testing.T) {

	t.Parallel()

	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	var buf bytes.Buffer
	lv := new(slog.LevelVar)
	lv.Set(slog.LevelDebug)

	logger, err := obs.NewLogger(&buf, "json", lv)
	if err != nil {
		t.Fatalf("NewLogger json: %v", err)
	}

	ctx, span := tp.Tracer("test").Start(context.Background(), "root")
	sc := span.SpanContext()

	logger.WithGroup("req").With(slog.String("k", "v")).InfoContext(ctx, "request completed", slog.Int("code", 200))
	span.End()

	var rec map[string]any
	if unmarshalErr := json.Unmarshal(buf.Bytes(), &rec); unmarshalErr != nil {
		t.Fatalf("unmarshal log json: %v\n%s", unmarshalErr, buf.String())
	}

	reqGroup, _ := rec["req"].(map[string]any)
	if reqGroup["trace_id"] != sc.TraceID().String() || reqGroup["span_id"] != sc.SpanID().String() {
		t.Fatalf("trace correlation missing: got %v, want trace=%s span=%s", rec, sc.TraceID(), sc.SpanID())
	}

	// GCP JSON key mapping.
	buf.Reset()
	gcpLogger, err := obs.NewLogger(&buf, "gcp_json", nil)
	if err != nil {
		t.Fatalf("NewLogger gcp_json: %v", err)
	}

	gcpLogger.InfoContext(ctx, "config loaded")
	if !strings.Contains(buf.String(), `"severity":"INFO"`) || !strings.Contains(buf.String(), `"message":"config loaded"`) {
		t.Fatalf("unexpected gcp_json log: %s", buf.String())
	}

	// Text format + SlogErrorHandler.
	buf.Reset()
	textLogger, err := obs.NewLogger(&buf, "text", lv)
	if err != nil {
		t.Fatalf("NewLogger text: %v", err)
	}

	eh := obs.SlogErrorHandler{Logger: textLogger}
	eh.Handle(ctx, errors.New("decode boom"))
	eh.Handle(ctx, nil)
	(obs.SlogErrorHandler{}).Handle(ctx, errors.New("ignored"))

	if !strings.Contains(buf.String(), "decode boom") || !strings.Contains(buf.String(), sc.TraceID().String()) {
		t.Fatalf("unexpected text error log: %s", buf.String())
	}

	if _, err := obs.NewLogger(&buf, "xml", nil); err == nil {
		t.Fatal("expected error for unsupported log format")
	}

	for _, pair := range []struct {
		raw  string
		want slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"warning", slog.LevelWarn},
		{"error", slog.LevelError},
	} {
		got, err := obs.ParseLogLevel(pair.raw)
		if err != nil || got != pair.want {
			t.Errorf("ParseLogLevel(%q) = (%v, %v), want %v", pair.raw, got, err, pair.want)
		}
	}

	if _, err := obs.ParseLogLevel("trace"); err == nil {
		t.Fatal("expected error for invalid log level")
	}
}

func TestInitTracerProviderNoopAndOTLP(t *testing.T) {

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	tp, shutdown, err := obs.InitTracerProvider(context.Background(), nil)
	if err != nil {
		t.Fatalf("InitTracerProvider noop failed: %v", err)
	}

	_, span := tp.Tracer("noop").Start(context.Background(), "op")
	if span.SpanContext().IsValid() {
		t.Fatal("expected invalid SpanContext from noop provider")
	}

	span.End()
	if sdErr := shutdown(context.Background()); sdErr != nil {
		t.Fatalf("noop shutdown failed: %v", sdErr)
	}

	var received atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	t.Cleanup(collector.Close)

	tp2, shutdown2, err := obs.InitTracerProvider(context.Background(), &obs.OTelConfig{
		ServiceName:    "bgpsieved-test",
		ServiceVersion: "test",
		OTLPEndpoint:   collector.URL + "/v1/traces",
		Insecure:       true,
	})

	if err != nil {
		t.Fatalf("InitTracerProvider OTLP failed: %v", err)
	}

	_, sp := tp2.Tracer("test").Start(context.Background(), "exported.span")
	sp.End()
	if sdErr := shutdown2(context.Background()); sdErr != nil {
		t.Fatalf("OTLP shutdown failed: %v", sdErr)
	}

	// Host:port OTLP endpoint form without scheme.
	hostPort := strings.TrimPrefix(collector.URL, "http://")
	tp3, shutdown3, err := obs.InitTracerProvider(context.Background(), &obs.OTelConfig{
		OTLPEndpoint: hostPort,
		Insecure:     true,
	})

	if err != nil {
		t.Fatalf("InitTracerProvider host:port failed: %v", err)
	}

	_, sp3 := tp3.Tracer("test").Start(context.Background(), "exported.hostport")
	sp3.End()
	if sdErr := shutdown3(context.Background()); sdErr != nil {
		t.Fatalf("host:port shutdown failed: %v", sdErr)
	}

	if received.Load() == 0 {
		t.Fatal("expected OTLP collector to receive exported trace batch")
	}
}

func TestMiddlewaresTracingMetricsAndLogging(t *testing.T) {

	t.Parallel()

	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	tracer := tp.Tracer("bgpsieve.test")
	reg := stdprometheus.NewRegistry()
	svcMetrics := obs.NewPrometheusServiceMetrics(reg)
	irrdMetrics := obs.NewPrometheusIRRdMetrics(reg)

	// Verify discard constructors work cleanly.
	_ = obs.NewDiscardServiceMetrics()
	_ = obs.NewDiscardIRRdMetrics()

	var logBuf bytes.Buffer
	lv := new(slog.LevelVar)
	lv.Set(slog.LevelDebug)
	logger, err := obs.NewLogger(&logBuf, "json", lv)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}

	// 1. Querier middleware chain: trace -> metrics -> log -> stub.
	stubQ := irrd.QuerierFunc(func(_ context.Context, req *irrd.BatchRequest) ([]irrd.Response, error) {
		if req.Backend == "broken" {
			return nil, irrd.ErrCircuitOpen
		}

		return []irrd.Response{
			{Code: 'A', Tokens: []string{"192.0.2.0/24"}, PayloadBytes: 13},
			{Code: 'C'},
			{Code: 'D'},
			{Code: 'E', Message: "multiple keys"},
			{Code: 'F', Message: "bad syntax"},
			{Code: '?'},
		}, nil
	})

	q := irrd.QuerierChain(
		obs.MiddlewareQuerierTrace(tracer),
		obs.MiddlewareQuerierMetrics(irrdMetrics),
		obs.MiddlewareQuerierLog(logger),
		obs.MiddlewareQuerierTrace(nil),
		obs.MiddlewareQuerierMetrics(nil),
		obs.MiddlewareQuerierLog(nil),
	)(stubQ)

	ctx, parent := tracer.Start(context.Background(), "parent")
	_, err = q.QueryBatch(ctx, &irrd.BatchRequest{
		Backend:  "radb",
		Addr:     "whois.radb.net:43",
		Commands: []string{"!iAS-A,1", "!gas100", "!6as100", "!sRADB", "!nagent", "!q"},
	})

	if err != nil {
		t.Fatalf("QueryBatch failed: %v", err)
	}

	if _, cbErr := q.QueryBatch(ctx, &irrd.BatchRequest{Backend: "broken", Commands: []string{"!gas200"}}); !errors.Is(cbErr, irrd.ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen, got %v", cbErr)
	}

	// 2. Expander middleware chain.
	v4 := radix.NewIPv4Tree()
	v4.Insert(netip.MustParsePrefix("10.0.0.0/24"))
	v4.Insert(netip.MustParsePrefix("81.9.0.0/24"))
	v4.Insert(netip.MustParsePrefix("81.9.1.0/24"))
	asSet := asn.NewSet()
	asSet.Add(20597)

	exp := bgpsieve.ExpanderChain(
		obs.MiddlewareExpanderTrace(tracer),
		obs.MiddlewareExpanderMetrics(svcMetrics),
		obs.MiddlewareExpanderLog(logger),
		obs.MiddlewareExpanderTrace(nil),
		obs.MiddlewareExpanderMetrics(nil),
		obs.MiddlewareExpanderLog(nil),
	)(bgpsieve.ExpanderFunc(func(_ context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
		if req.Backend == "fail" {
			return nil, errors.New("upstream fail")
		}

		return &bgpsieve.RawResult{
			V4:              v4,
			V6:              radix.NewIPv6Tree(),
			ASNs:            asSet,
			IRRdQueries:     0,
			BFSWaves:        2,
			StoplistSkipped: 1,
			PrunedASNs:      1,
			SourcePins:      1,
		}, nil
	}))

	raw, err := exp.Expand(ctx, &bgpsieve.ExpandRequest{
		Backend:        "radb",
		Sources:        []string{"RADB"},
		AddressFamily:  bgpsieve.IPv4,
		Objects:        []string{"RIPE::AS-ELTEL"},
		ExpandPrefixes: true,
	})

	if err != nil {
		t.Fatalf("Expand failed: %v", err)
	}

	if _, expErr := exp.Expand(ctx, &bgpsieve.ExpandRequest{Backend: "fail"}); expErr == nil {
		t.Fatal("expected Expand error")
	}

	// 3. Transformer middleware.
	xform := bgpsieve.TransformerChain(
		obs.MiddlewareTransformerTrace(tracer),
		obs.MiddlewareTransformerTrace(nil),
	)(bgpsieve.DefaultTransformer())

	res, err := xform.Transform(ctx, raw, &bgpsieve.TransformOptions{
		StripBogons:    true,
		RefineHigh:     24,
		Aggregate:      true,
		HyperAggregate: true,
	})

	if err != nil {
		t.Fatalf("Transform failed: %v", err)
	}

	if _, limErr := xform.Transform(ctx, raw, &bgpsieve.TransformOptions{MaxPrefixes: 1}); !errors.Is(limErr, bgpsieve.ErrPrefixLimitExceeded) {
		t.Fatalf("expected ErrPrefixLimitExceeded, got %v", limErr)
	}

	// 4. Renderer middleware.
	rend := bgpsieve.RendererChain(
		obs.MiddlewareRendererTrace(tracer),
		obs.MiddlewareRendererTrace(nil),
	)(bgpsieve.NewRenderer(nil))

	var out bytes.Buffer
	if rendErr := rend.Render(ctx, &out, res, bgpsieve.VendorCisco, &format.Options{Name: "TEST", Generation: format.GenPrefixList}); rendErr != nil {
		t.Fatalf("Render failed: %v", rendErr)
	}

	if rendErr := rend.Render(ctx, nil, res, bgpsieve.VendorCisco, nil); !errors.Is(rendErr, bgpsieve.ErrNilWriter) {
		t.Fatalf("expected ErrNilWriter, got %v", rendErr)
	}

	parent.End()

	// Verify span hierarchy, events, and error recording.
	ended := sr.Ended()
	spanByName := make(map[string]sdktrace.ReadOnlySpan)
	for _, s := range ended {
		spanByName[s.Name()] = s
	}

	for _, want := range []string{"irrd.QueryBatch", "bgpsieve.Expand", "bgpsieve.Transform", "bgpsieve.Render"} {
		if _, ok := spanByName[want]; !ok {
			t.Errorf("missing expected span %q", want)
		}
	}

	hasErrorSpan := false
	hasAggregateEvent := false
	hasFormatEvent := false
	hasAnomalyEvent := false
	for _, s := range ended {
		if s.Status().Code == codes.Error {
			hasErrorSpan = true
		}

		for _, ev := range s.Events() {
			switch ev.Name {
			case "radix.aggregate.completed":
				hasAggregateEvent = true

			case "format.completed":
				hasFormatEvent = true

			case "irrd.reply.anomaly":
				hasAnomalyEvent = true
			}
		}
	}

	if !hasErrorSpan || !hasAggregateEvent || !hasFormatEvent || !hasAnomalyEvent {
		t.Fatalf("missing span telemetry: error=%v agg=%v fmt=%v anomaly=%v", hasErrorSpan, hasAggregateEvent, hasFormatEvent, hasAnomalyEvent)
	}

	// Verify custom Prometheus registry gathered non-zero metrics without global pollution.
	count, err := testutil.GatherAndCount(reg, "bgpsieve_irrd_queries_total", "bgpsieve_expansion_prefixes", "bgpsieve_irrd_polite_throttled_total")
	if err != nil || count < 3 {
		t.Fatalf("GatherAndCount = (%d, %v), want >= 3", count, err)
	}

	// Verify generic Go kit metrics work cleanly with MiddlewareExpanderMetrics.
	genPfx := generic.NewHistogram("pfx", 10)
	genASN := generic.NewHistogram("asn", 10)
	genExp := obs.MiddlewareExpanderMetrics(&obs.ServiceMetrics{
		PrefixesCount: genPfx,
		ASNsCount:     genASN,
	})(bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
		return &bgpsieve.RawResult{V4: v4, ASNs: asSet}, nil
	}))

	if _, err := genExp.Expand(ctx, &bgpsieve.ExpandRequest{}); err != nil {
		t.Fatalf("generic expander failed: %v", err)
	}

	if genPfx.Quantile(0.5) != 3 || genASN.Quantile(0.5) != 1 {
		t.Fatalf("generic histogram values pfx=%v asn=%v, want 3 and 1", genPfx.Quantile(0.5), genASN.Quantile(0.5))
	}
}
