package bgpsieve

import (
	"context"
	"log/slog"
	"time"
)

// MiddlewareExpander decorates an [Expander] with cross-cutting behavior such
// as caching, debug logging, metrics, or distributed tracing.
type MiddlewareExpander func(Expander) Expander

// MiddlewareExpanderLog returns a [MiddlewareExpander] that logs completed
// expansions at Debug level and failures at Error level using stdlib [log/slog].
// When logger is nil, the middleware is a no-op.
func MiddlewareExpanderLog(logger *slog.Logger) MiddlewareExpander {

	return func(next Expander) Expander {
		if logger == nil {
			return next
		}

		return ExpanderFunc(func(ctx context.Context, req *ExpandRequest) (*RawResult, error) {
			start := time.Now()
			raw, err := next.Expand(ctx, req)
			elapsedMs := time.Since(start).Milliseconds()

			if err != nil {
				logger.ErrorContext(ctx, "expansion failed",
					slog.Int64("duration_ms", elapsedMs),
					slog.String("error", err.Error()),
				)
				return nil, err
			}

			v4Count := 0
			if raw.V4 != nil {
				v4Count = raw.V4.Len()
			}

			v6Count := 0
			if raw.V6 != nil {
				v6Count = raw.V6.Len()
			}

			asnCount := 0
			if raw.ASNs != nil {
				asnCount = raw.ASNs.Len()
			}

			logger.DebugContext(ctx, "expansion completed",
				slog.Int("prefixes_v4", v4Count),
				slog.Int("prefixes_v6", v6Count),
				slog.Int("asns", asnCount),
				slog.Int("irrd_queries", raw.IRRdQueries),
				slog.Int("bfs_waves", raw.BFSWaves),
				slog.Int("stoplist_skipped", raw.StoplistSkipped),
				slog.Int("pruned_asns", raw.PrunedASNs),
				slog.Int64("duration_ms", elapsedMs),
			)

			return raw, nil
		})
	}
}
