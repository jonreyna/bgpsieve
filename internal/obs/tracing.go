package obs

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// Tracing wraps an initialized OpenTelemetry [trace.TracerProvider] and its
// shutdown hook so callers receive a concrete type rather than an interface.
type Tracing struct {
	trace.TracerProvider
	shutdown func(context.Context) error
}

// NewTracing initializes an OpenTelemetry [Tracing] provider backed by
// OTLP/HTTP when an endpoint is configured, or a zero-overhead noop provider
// when unconfigured. It also configures global W3C TraceContext + Baggage
// propagation.
func NewTracing(ctx context.Context, config *OTelConfig) (*Tracing, error) {

	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	var resolved OTelConfig
	if config != nil {
		resolved = *config
	}

	endpoint, isSignalSpecific := resolveOTLPEndpoint(resolved.OTLPEndpoint)
	if endpoint == "" {
		provider := noop.NewTracerProvider()
		otel.SetTracerProvider(provider)
		return &Tracing{TracerProvider: provider}, nil
	}

	options := buildOTLPHTTPOptions(endpoint, isSignalSpecific, resolved.Insecure)
	exporter, err := otlptracehttp.New(ctx, options...)
	if err != nil {
		return nil, fmt.Errorf("init otlp trace exporter: %w", err)
	}

	res := buildOTelResource(ctx, resolved.ServiceName, resolved.ServiceVersion)

	provider := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
	)

	otel.SetTracerProvider(provider)
	return &Tracing{
		TracerProvider: provider,
		shutdown:       provider.Shutdown,
	}, nil
}

// Shutdown flushes pending spans and shuts down the underlying trace provider.
func (tracing *Tracing) Shutdown(ctx context.Context) error {

	if tracing == nil || tracing.shutdown == nil {
		return nil
	}

	return tracing.shutdown(ctx)
}

func buildOTelResource(ctx context.Context, explicitServiceName, serviceVersion string) *resource.Resource {

	envRes, envErr := resource.New(ctx, resource.WithFromEnv())
	svcName := strings.TrimSpace(explicitServiceName)
	if svcName == "" {
		svcName = strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	}

	hasEnvServiceName := false
	if envErr == nil && envRes != nil {
		if val, ok := envRes.Set().Value(semconv.ServiceNameKey); ok && strings.TrimSpace(val.AsString()) != "" {
			hasEnvServiceName = true
		}
	}

	if svcName == "" && !hasEnvServiceName {
		svcName = "bgpsieved"
	}

	var attrs []attribute.KeyValue
	if svcName != "" {
		attrs = append(attrs, semconv.ServiceName(svcName))
	}

	if serviceVersion != "" {
		attrs = append(attrs, semconv.ServiceVersion(serviceVersion))
	}

	resOpts := []resource.Option{resource.WithFromEnv()}
	if len(attrs) > 0 {
		resOpts = append(resOpts, resource.WithAttributes(attrs...))
	}

	res, err := resource.New(ctx, resOpts...)
	if err != nil {
		return resource.NewWithAttributes(semconv.SchemaURL, attrs...)
	}

	return res
}

func resolveOTLPEndpoint(explicit string) (string, bool) {

	if endpoint := strings.TrimSpace(explicit); endpoint != "" {
		return endpoint, false
	}

	if endpoint := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")); endpoint != "" {
		return endpoint, true
	}

	return strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")), false
}

func buildOTLPHTTPOptions(endpoint string, isSignalSpecific, insecure bool) []otlptracehttp.Option {

	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		parsed, err := url.Parse(endpoint)
		if err == nil {
			switch {
			case parsed.Path == "" || parsed.Path == "/":
				parsed.Path = "/v1/traces"

			case !isSignalSpecific && !strings.HasSuffix(parsed.Path, "/v1/traces"):
				parsed.Path = strings.TrimRight(parsed.Path, "/") + "/v1/traces"
			}

			endpoint = parsed.String()
		}

		options := []otlptracehttp.Option{otlptracehttp.WithEndpointURL(endpoint)}
		if err == nil && parsed.Scheme == "http" {
			options = append(options, otlptracehttp.WithInsecure())
		}

		return options
	}

	options := []otlptracehttp.Option{otlptracehttp.WithEndpoint(endpoint)}
	if insecure {
		options = append(options, otlptracehttp.WithInsecure())
	}

	return options
}
