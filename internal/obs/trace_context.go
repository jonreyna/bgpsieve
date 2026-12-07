package obs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

var (
	// ErrInvalidLogLevel indicates an unsupported logging level name.
	ErrInvalidLogLevel = errors.New("invalid log level")
	// ErrInvalidLogFormat indicates an unsupported logging format name.
	ErrInvalidLogFormat = errors.New("invalid log format")
)

// TraceContext decorates any [slog.Handler] to automatically attach
// OpenTelemetry trace correlation fields on every *Context log call. When
// GCPFormat is true, it emits top-level Cloud Logging fields
// ("logging.googleapis.com/trace", "logging.googleapis.com/spanId",
// "logging.googleapis.com/trace_sampled"); otherwise it emits "trace_id" and
// "span_id".
type TraceContext struct {
	// Handler is the underlying slog handler receiving enriched records.
	slog.Handler
	// GCPFormat switches trace attributes to Google Cloud Logging JSON keys.
	GCPFormat bool
	// GCPProjectID formats logging.googleapis.com/trace as
	// "projects/<GCPProjectID>/traces/<trace_id>" when non-empty.
	GCPProjectID string
}

// Handle attaches OpenTelemetry trace context fields from ctx before delegating
// to the underlying handler.
//
//nolint:gocritic // slog.Handler interface requires slog.Record by value.
func (handler TraceContext) Handle(ctx context.Context, request slog.Record) error {

	if spanCtx := trace.SpanFromContext(ctx).SpanContext(); spanCtx.IsValid() {
		if handler.GCPFormat {
			traceVal := spanCtx.TraceID().String()
			if handler.GCPProjectID != "" {
				traceVal = "projects/" + handler.GCPProjectID + "/traces/" + traceVal
			}

			//nolint:sloglint // Google Cloud Logging requires exact logging.googleapis.com/* keys.
			request.AddAttrs(
				slog.String("logging.googleapis.com/trace", traceVal),
				slog.String("logging.googleapis.com/spanId", spanCtx.SpanID().String()),
				slog.Bool("logging.googleapis.com/trace_sampled", spanCtx.IsSampled()),
			)
		} else {
			request.AddAttrs(
				slog.String("trace_id", spanCtx.TraceID().String()),
				slog.String("span_id", spanCtx.SpanID().String()),
			)
		}
	}

	if err := handler.Handler.Handle(ctx, request); err != nil {
		return fmt.Errorf("handle trace log record: %w", err)
	}

	return nil
}

// WithAttrs preserves [TraceContext] wrapping when attributes are bound.
func (handler TraceContext) WithAttrs(attrs []slog.Attr) slog.Handler {

	return TraceContext{
		Handler:      handler.Handler.WithAttrs(attrs),
		GCPFormat:    handler.GCPFormat,
		GCPProjectID: handler.GCPProjectID,
	}
}

// WithGroup preserves [TraceContext] wrapping when a log group is opened.
func (handler TraceContext) WithGroup(name string) slog.Handler {

	return TraceContext{
		Handler:      handler.Handler.WithGroup(name),
		GCPFormat:    handler.GCPFormat,
		GCPProjectID: handler.GCPProjectID,
	}
}

// ParseLogLevel converts a case-insensitive severity string ("debug", "info",
// "warn", or "error") into a [slog.Level].
func ParseLogLevel(raw string) (slog.Level, error) {

	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil

	case "info", "":
		return slog.LevelInfo, nil

	case "warn", "warning":
		return slog.LevelWarn, nil

	case "error":
		return slog.LevelError, nil

	default:
		return slog.LevelInfo, fmt.Errorf("%w %q: expected debug, info, warn, or error", ErrInvalidLogLevel, raw)
	}
}

// NewLogger constructs a trace-correlated [*slog.Logger] writing to w in
// "json", "gcp_json", or "text" format controlled dynamically by levelVar.
func NewLogger(writer io.Writer, format string, levelVar *slog.LevelVar) (*slog.Logger, error) {

	if levelVar == nil {
		levelVar = new(slog.LevelVar)
	}

	var (
		base      slog.Handler
		gcpFormat bool
	)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "":
		base = slog.NewJSONHandler(writer, &slog.HandlerOptions{Level: levelVar})

	case "gcp_json":
		gcpFormat = true
		base = slog.NewJSONHandler(writer, &slog.HandlerOptions{
			Level:       levelVar,
			ReplaceAttr: replaceGCPAttr,
		})

	case "text":
		base = slog.NewTextHandler(writer, &slog.HandlerOptions{Level: levelVar})

	default:
		return nil, fmt.Errorf("%w %q: expected json, gcp_json, or text", ErrInvalidLogFormat, format)
	}

	return slog.New(TraceContext{
		Handler:      base,
		GCPFormat:    gcpFormat,
		GCPProjectID: detectGCPProjectID(),
	}), nil
}

func detectGCPProjectID() string {

	for _, key := range []string{"GOOGLE_CLOUD_PROJECT", "GCP_PROJECT", "GCLOUD_PROJECT"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}

	return ""
}

func replaceGCPAttr(_ []string, first slog.Attr) slog.Attr {

	switch first.Key {
	case slog.TimeKey:
		first.Key = "timestamp"

	case slog.LevelKey:
		first.Key = "severity"
		if lvl, ok := first.Value.Any().(slog.Level); ok && lvl == slog.LevelWarn {
			first.Value = slog.StringValue("WARNING")
		}

	case slog.MessageKey:
		first.Key = "message"
	}

	return first
}
