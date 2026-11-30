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

// OTelConfig configures OpenTelemetry tracing initialization for bgpsieved.
type OTelConfig struct {
	// ServiceName sets the OTel service.name resource attribute (default OTEL_SERVICE_NAME or "bgpsieved").
	ServiceName string
	// ServiceVersion sets the OTel service.version resource attribute.
	ServiceVersion string
	// OTLPEndpoint overrides OTEL_EXPORTER_OTLP_TRACES_ENDPOINT / OTEL_EXPORTER_OTLP_ENDPOINT.
	// When empty and both env vars are unset, a zero-overhead noop provider is returned.
	OTLPEndpoint string
	// Insecure disables TLS when connecting to a bare host:port OTLP/HTTP collector.
	Insecure bool
}

// InitTracerProvider initializes an OpenTelemetry [trace.TracerProvider] backed
// by OTLP/HTTP when an endpoint is configured, or a zero-overhead noop provider
// when unconfigured. It also configures global W3C TraceContext + Baggage propagation.
func InitTracerProvider(ctx context.Context, cfg *OTelConfig) (trace.TracerProvider, func(context.Context) error, error) {

	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	var c OTelConfig
	if cfg != nil {
		c = *cfg
	}

	endpoint, isSignalSpecific := resolveOTLPEndpoint(c.OTLPEndpoint)
	if endpoint == "" {
		tp := noop.NewTracerProvider()
		otel.SetTracerProvider(tp)
		return tp, func(context.Context) error { return nil }, nil
	}

	opts := buildOTLPHTTPOptions(endpoint, isSignalSpecific, c.Insecure)
	exporter, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("init otlp trace exporter: %w", err)
	}

	res := buildOTelResource(ctx, c.ServiceName, c.ServiceVersion)

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
	)

	otel.SetTracerProvider(tp)
	return tp, tp.Shutdown, nil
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

	if ep := strings.TrimSpace(explicit); ep != "" {
		return ep, false
	}

	if ep := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")); ep != "" {
		return ep, true
	}

	return strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")), false
}

func buildOTLPHTTPOptions(endpoint string, isSignalSpecific, insecure bool) []otlptracehttp.Option {

	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		u, err := url.Parse(endpoint)
		if err == nil {
			switch {
			case u.Path == "" || u.Path == "/":
				u.Path = "/v1/traces"

			case !isSignalSpecific && !strings.HasSuffix(u.Path, "/v1/traces"):
				u.Path = strings.TrimRight(u.Path, "/") + "/v1/traces"
			}

			endpoint = u.String()
		}

		opts := []otlptracehttp.Option{otlptracehttp.WithEndpointURL(endpoint)}
		if err == nil && u.Scheme == "http" {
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
