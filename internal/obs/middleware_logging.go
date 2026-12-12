package obs

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/go-kit/kit/ratelimit"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/irrd"
)

// ExpanderMiddlewareLog emits completed-action Debug logs for IRR expansions
// (and Error logs on failure) without duplicating the Endpoint-level Info log.
func ExpanderMiddlewareLog(logger *slog.Logger) bgpsieve.ExpanderMiddleware {

	return func(next bgpsieve.Expander) bgpsieve.Expander {

		if logger == nil {
			return next
		}

		return bgpsieve.ExpanderFunc(func(ctx context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {

			start := time.Now()
			raw, err := next.Expand(ctx, req)
			durMs := time.Since(start).Milliseconds()

			backend := ""
			objectCount := 0
			if req != nil {
				backend = req.Backend
				if backend == "" {
					backend = req.Addr
				}

				objectCount = len(req.Objects)
			}

			if errors.Is(err, context.Canceled) || errors.Is(err, ratelimit.ErrLimited) {
				return nil, err
			}
			if err != nil {
				logger.ErrorContext(ctx, "irrd expansion failed",
					slog.String(labelBackend, backend),
					slog.Int("object_count", objectCount),
					slog.Int64("duration_ms", durMs),
					slog.Any("error", err),
				)

				return nil, err
			}

			v4Count, v6Count, asnCount := rawCounts(raw)
			queries := 0
			if raw != nil {
				queries = raw.IRRdQueries
			}

			logger.DebugContext(ctx, "irrd expansion completed",
				slog.String(labelBackend, backend),
				slog.Int("object_count", objectCount),
				slog.Int("prefixes_v4", v4Count),
				slog.Int("prefixes_v6", v6Count),
				slog.Int("asns", asnCount),
				slog.Int("irrd_queries", queries),
				slog.Int64("duration_ms", durMs),
			)

			return raw, nil
		})
	}
}

// QuerierMiddlewareLog emits completed-action Debug logs for upstream IRRd
// wire batches and Warn logs on transport or protocol errors.
func QuerierMiddlewareLog(logger *slog.Logger) irrd.QuerierMiddleware {

	return func(next irrd.Querier) irrd.Querier {

		if logger == nil {
			return next
		}

		return irrd.QuerierFunc(func(ctx context.Context, req *irrd.BatchRequest) ([]irrd.Response, error) {

			start := time.Now()
			resps, err := next.QueryBatch(ctx, req)
			durMs := time.Since(start).Milliseconds()

			backend, cmdType, batchSize := batchTelemetryFields(req)
			if err != nil {
				logger.WarnContext(ctx, "irrd batch failed",
					slog.String(labelBackend, backend),
					slog.String("command", cmdType),
					slog.Int("batch_size", batchSize),
					slog.Int64("duration_ms", durMs),
					slog.Any("error", err),
				)

				return nil, err
			}

			logger.DebugContext(ctx, "irrd batch queried",
				slog.String(labelBackend, backend),
				slog.String("command", cmdType),
				slog.Int("batch_size", batchSize),
				slog.Int("responses", len(resps)),
				slog.Int64("duration_ms", durMs),
			)

			return resps, nil
		})
	}
}

func rawCounts(raw *bgpsieve.RawResult) (int, int, int) {

	if raw == nil {
		return 0, 0, 0
	}

	var ipv4, ipv6, asns int

	if raw.V4 != nil {
		ipv4 = raw.V4.Len()
	}

	if raw.V6 != nil {
		ipv6 = raw.V6.Len()
	}

	if raw.ASNs != nil {
		asns = raw.ASNs.Len()
	}

	return ipv4, ipv6, asns
}
