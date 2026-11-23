package obs

import (
	"context"
	"log/slog"
)

// SlogErrorHandler bridges Go kit transport errors (implementing
// github.com/go-kit/kit/transport.ErrorHandler) to structured trace-correlated
// log/slog output.
type SlogErrorHandler struct {
	// Logger receives transport-layer error diagnostics.
	Logger *slog.Logger
}

// Handle logs err with ctx so trace_id and span_id correlate automatically.
func (h SlogErrorHandler) Handle(ctx context.Context, err error) {

	if h.Logger == nil || err == nil {
		return
	}

	h.Logger.ErrorContext(ctx, "http transport error", slog.Any("error", err))
}
