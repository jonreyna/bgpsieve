package bgpsieve

import (
	"context"
	"log/slog"
	"time"
)

// ExpanderMiddleware decorates an [Expander] with cross-cutting behavior such
// as caching, debug logging, metrics, or distributed tracing.
type ExpanderMiddleware func(Expander) Expander

// ExpanderMiddlewareLog returns a [ExpanderMiddleware] that logs completed
// expansions at Debug level and failures at Error level using stdlib [log/slog].
// When logger is nil, the middleware is a no-op.
func ExpanderMiddlewareLog(logger *slog.Logger) ExpanderMiddleware {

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

			var v4Count, v6Count, asnCount, queries, waves, skipped, pruned int
			if raw != nil {
				if raw.V4 != nil {
					v4Count = raw.V4.Len()
				}

				if raw.V6 != nil {
					v6Count = raw.V6.Len()
				}

				if raw.ASNs != nil {
					asnCount = raw.ASNs.Len()
				}

				queries = raw.IRRdQueries
				waves = raw.BFSWaves
				skipped = raw.StoplistSkipped
				pruned = raw.PrunedASNs
			}

			logger.DebugContext(ctx, "expansion completed",
				slog.Int("prefixes_v4", v4Count),
				slog.Int("prefixes_v6", v6Count),
				slog.Int("asns", asnCount),
				slog.Int("irrd_queries", queries),
				slog.Int("bfs_waves", waves),
				slog.Int("stoplist_skipped", skipped),
				slog.Int("pruned_asns", pruned),
				slog.Int64("duration_ms", elapsedMs),
			)

			return raw, nil
		})
	}
}
