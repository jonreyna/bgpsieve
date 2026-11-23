package obs

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

// TraceContextHandler decorates any [slog.Handler] to automatically attach
// OpenTelemetry trace_id and span_id attributes whenever a valid span exists
// in the context passed to a *Context log call.
type TraceContextHandler struct {
	// Handler is the underlying slog handler receiving enriched records.
	slog.Handler
}

// Handle attaches trace_id and span_id from ctx before delegating to the
// underlying handler.
func (h TraceContextHandler) Handle(ctx context.Context, r slog.Record) error { //nolint:gocritic // slog.Handler interface requires slog.Record by value.

	if sc := trace.SpanFromContext(ctx).SpanContext(); sc.IsValid() {
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
		)
	}

	return h.Handler.Handle(ctx, r)
}

// WithAttrs preserves [TraceContextHandler] wrapping when attributes are bound.
func (h TraceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return TraceContextHandler{Handler: h.Handler.WithAttrs(attrs)}
}

// WithGroup preserves [TraceContextHandler] wrapping when a log group is opened.
func (h TraceContextHandler) WithGroup(name string) slog.Handler {
	return TraceContextHandler{Handler: h.Handler.WithGroup(name)}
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

	var base slog.Handler
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "":
		base = slog.NewJSONHandler(w, &slog.HandlerOptions{Level: levelVar})

	case "gcp_json":
		base = slog.NewJSONHandler(w, &slog.HandlerOptions{
			Level:       levelVar,
			ReplaceAttr: replaceGCPAttr,
		})

	case "text":
		base = slog.NewTextHandler(w, &slog.HandlerOptions{Level: levelVar})

	default:
		return nil, fmt.Errorf("invalid log format %q: expected json, gcp_json, or text", format)
	}

	return slog.New(TraceContextHandler{Handler: base}), nil
}

func replaceGCPAttr(_ []string, a slog.Attr) slog.Attr {

	switch a.Key {
	case slog.TimeKey:
		a.Key = "timestamp"

	case slog.LevelKey:
		a.Key = "severity"

	case slog.MessageKey:
		a.Key = "message"
	}

	return a
}
