package obs

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

// TraceContextHandler decorates any [slog.Handler] to automatically attach
// OpenTelemetry trace correlation fields on every *Context log call. When
// GCPFormat is true, it emits top-level Cloud Logging fields
// ("logging.googleapis.com/trace", "logging.googleapis.com/spanId",
// "logging.googleapis.com/trace_sampled"); otherwise it emits "trace_id" and
// "span_id".
type TraceContextHandler struct {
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
func (h TraceContextHandler) Handle(ctx context.Context, r slog.Record) error { //nolint:gocritic // slog.Handler interface requires slog.Record by value.

	if sc := trace.SpanFromContext(ctx).SpanContext(); sc.IsValid() {
		if h.GCPFormat {
			traceVal := sc.TraceID().String()
			if h.GCPProjectID != "" {
				traceVal = "projects/" + h.GCPProjectID + "/traces/" + traceVal
			}

			r.AddAttrs(
				slog.String("logging.googleapis.com/trace", traceVal),              //nolint:sloglint // Google Cloud Logging requires exact logging.googleapis.com/trace key.
				slog.String("logging.googleapis.com/spanId", sc.SpanID().String()), //nolint:sloglint // Google Cloud Logging requires exact logging.googleapis.com/spanId key.
				slog.Bool("logging.googleapis.com/trace_sampled", sc.IsSampled()),  //nolint:sloglint // Google Cloud Logging requires exact logging.googleapis.com/trace_sampled key.
			)
		} else {
			r.AddAttrs(
				slog.String("trace_id", sc.TraceID().String()),
				slog.String("span_id", sc.SpanID().String()),
			)
		}
	}

	return h.Handler.Handle(ctx, r)
}

// WithAttrs preserves [TraceContextHandler] wrapping when attributes are bound.
func (h TraceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return TraceContextHandler{
		Handler:      h.Handler.WithAttrs(attrs),
		GCPFormat:    h.GCPFormat,
		GCPProjectID: h.GCPProjectID,
	}
}

// WithGroup preserves [TraceContextHandler] wrapping when a log group is opened.
func (h TraceContextHandler) WithGroup(name string) slog.Handler {
	return TraceContextHandler{
		Handler:      h.Handler.WithGroup(name),
		GCPFormat:    h.GCPFormat,
		GCPProjectID: h.GCPProjectID,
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
		return slog.LevelInfo, fmt.Errorf("invalid log level %q: expected debug, info, warn, or error", raw)
	}
}

// NewLogger constructs a trace-correlated [*slog.Logger] writing to w in
// "json", "gcp_json", or "text" format controlled dynamically by levelVar.
func NewLogger(w io.Writer, format string, levelVar *slog.LevelVar) (*slog.Logger, error) {

	if levelVar == nil {
		levelVar = new(slog.LevelVar)
	}

	var (
		base      slog.Handler
		gcpFormat bool
	)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "":
		base = slog.NewJSONHandler(w, &slog.HandlerOptions{Level: levelVar})

	case "gcp_json":
		gcpFormat = true
		base = slog.NewJSONHandler(w, &slog.HandlerOptions{
			Level:       levelVar,
			ReplaceAttr: replaceGCPAttr,
		})

	case "text":
		base = slog.NewTextHandler(w, &slog.HandlerOptions{Level: levelVar})

	default:
		return nil, fmt.Errorf("invalid log format %q: expected json, gcp_json, or text", format)
	}

	return slog.New(TraceContextHandler{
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

func replaceGCPAttr(_ []string, a slog.Attr) slog.Attr {

	switch a.Key {
	case slog.TimeKey:
		a.Key = "timestamp"

	case slog.LevelKey:
		a.Key = "severity"
		if lvl, ok := a.Value.Any().(slog.Level); ok && lvl == slog.LevelWarn {
			a.Value = slog.StringValue("WARNING")
		}

	case slog.MessageKey:
		a.Key = "message"
	}

	return a
}
