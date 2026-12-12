package bgpsieve

import (
	"context"
	"io"
	"log/slog"
	"time"
)

// GeneratorMiddleware decorates a [Generator] with cross-cutting behavior such
// as structured completion logging.
type GeneratorMiddleware func(Generator) Generator

// GeneratorMiddlewareLog returns a [GeneratorMiddleware] that emits one
// canonical completed-action log record per generation call using [log/slog].
// When logger is nil, the middleware is a no-op.
func GeneratorMiddlewareLog(logger *slog.Logger) GeneratorMiddleware {

	return func(next Generator) Generator {

		if logger == nil {
			return next
		}

		return GeneratorFunc(func(ctx context.Context, req *Request, w io.Writer) (*Result, error) {

			start := time.Now()
			res, err := next.Generate(ctx, req, w)
			elapsedMs := time.Since(start).Milliseconds()

			vendor := VendorCisco
			gen := GenPrefixList
			if req != nil {
				vendor = req.effectiveVendor()
				gen = req.effectiveGeneration()
			}

			if err == nil && res == nil {
				err = ErrNilResult
			}

			if err != nil {
				logger.ErrorContext(ctx, "generation failed",
					slog.String("vendor", string(vendor)),
					slog.String("generation", string(gen)),
					slog.Int64("duration_ms", elapsedMs),
					slog.String("error", err.Error()),
				)
				return nil, err
			}

			logger.InfoContext(ctx, "generation completed",
				slog.String("vendor", string(vendor)),
				slog.String("generation", string(gen)),
				slog.Int("prefixes_v4", res.Stats.IPv4Prefixes),
				slog.Int("prefixes_v6", res.Stats.IPv6Prefixes),
				slog.Int("asns", res.Stats.ASNs),
				slog.Int("irrd_queries", res.Stats.IRRdQueries),
				slog.Int64("duration_ms", elapsedMs),
			)

			return res, nil
		})
	}
}
