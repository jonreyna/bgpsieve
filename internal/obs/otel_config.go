package obs

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// OTelConfig configures OpenTelemetry trace export and service identity.
type OTelConfig struct {
	// ServiceName sets the OTel service.name resource attribute (default "bgpsieved").
	ServiceName string
	// ServiceVersion sets the OTel service.version resource attribute.
	ServiceVersion string
	// OTLPEndpoint configures the OTLP/HTTP collector endpoint (falls back to
	// OTEL_EXPORTER_OTLP_ENDPOINT). When empty, a zero-overhead noop provider is returned.
	OTLPEndpoint string
	// Insecure disables TLS when connecting to a local/in-cluster OTLP/HTTP endpoint.
	Insecure bool
}

// InitTracerProvider initializes an OpenTelemetry [trace.TracerProvider] and
// configures W3C TraceContext + Baggage propagation globally. When no OTLP
// endpoint is configured, it returns a zero-overhead noop provider.
func InitTracerProvider(ctx context.Context, cfg *OTelConfig) (trace.TracerProvider, func(context.Context) error, error) {

	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	var c OTelConfig
	if cfg != nil {
		c = *cfg
	}

	endpoint := strings.TrimSpace(c.OTLPEndpoint)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	}

	if endpoint == "" {
		tp := noop.NewTracerProvider()
		otel.SetTracerProvider(tp)
		return tp, func(context.Context) error { return nil }, nil
	}

	svcName := strings.TrimSpace(c.ServiceName)
	if svcName == "" {
		svcName = strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	}

	if svcName == "" {
		svcName = "bgpsieved"
	}

	opts := buildOTLPHTTPOptions(endpoint, c.Insecure)
	exporter, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("init otlp trace exporter: %w", err)
	}

	res := resource.NewWithAttributes(
		semconv.SchemaURL,
		semconv.ServiceName(svcName),
		semconv.ServiceVersion(c.ServiceVersion),
	)

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
	)

	otel.SetTracerProvider(tp)
	return tp, tp.Shutdown, nil
}

func buildOTLPHTTPOptions(endpoint string, insecure bool) []otlptracehttp.Option {

	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		opts := []otlptracehttp.Option{otlptracehttp.WithEndpointURL(endpoint)}
		if u, err := url.Parse(endpoint); err == nil && u.Scheme == "http" {
			opts = append(opts, otlptracehttp.WithInsecure())
		}

		return opts
	}

	opts := []otlptracehttp.Option{otlptracehttp.WithEndpoint(endpoint)}
	if insecure {
		opts = append(opts, otlptracehttp.WithInsecure())
	}

	return opts
}
