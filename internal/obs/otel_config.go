package obs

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
