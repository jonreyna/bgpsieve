package obs

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/irrd"
)

// ExpanderMiddlewareMetrics records domain-specific prefix and ASN distribution
// histograms for completed IRR expansions. RED metrics are owned by the HTTP
// endpoint layer so counters never overlap.
func ExpanderMiddlewareMetrics(metrics *ServiceMetrics) bgpsieve.ExpanderMiddleware {

	return func(next bgpsieve.Expander) bgpsieve.Expander {

		if metrics == nil {
			return next
		}

		return bgpsieve.ExpanderFunc(func(ctx context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {

			raw, err := next.Expand(ctx, req)
			if err == nil && raw != nil {
				observeExpanderMetrics(metrics, req, raw)
			}

			return raw, err
		})
	}
}

func observeExpanderMetrics(metrics *ServiceMetrics, req *bgpsieve.ExpandRequest, raw *bgpsieve.RawResult) {

	v4, ipv6, asns := rawCounts(raw)
	if metrics.PrefixesCount != nil {
		if raw.V4 != nil {
			metrics.PrefixesCount.With("family", "ipv4").Observe(float64(v4))
		}

		if raw.V6 != nil {
			metrics.PrefixesCount.With("family", "ipv6").Observe(float64(ipv6))
		}
	}

	if metrics.ASNsCount != nil {
		genLabel := "as"
		if req != nil && req.ExpandPrefixes {
			genLabel = "prefix"
		}

		metrics.ASNsCount.With(labelGeneration, genLabel).Observe(float64(asns))
	}
}

// QuerierMiddlewareMetrics records upstream IRRd command counts, reply-code
// breakdowns, and batch latency histograms on [IRRdMetrics].
func QuerierMiddlewareMetrics(metrics *IRRdMetrics) irrd.QuerierMiddleware {

	return func(next irrd.Querier) irrd.Querier {

		if metrics == nil {
			return next
		}

		return irrd.QuerierFunc(func(ctx context.Context, req *irrd.BatchRequest) ([]irrd.Response, error) {

			start := time.Now()
			resps, err := next.QueryBatch(ctx, req)
			observeQuerierMetrics(metrics, req, resps, err, time.Since(start).Seconds())
			return resps, err
		})
	}
}

func observeQuerierMetrics(
	metrics *IRRdMetrics,
	req *irrd.BatchRequest,
	resps []irrd.Response,
	err error,
	elapsed float64,
) {

	backend, cmdType, batchSize := batchTelemetryFields(req)
	if metrics.QueryDuration != nil {
		metrics.QueryDuration.With(labelBackend, backend, "command", cmdType).Observe(elapsed)
	}

	if metrics.QueriesTotal == nil {
		return
	}

	if err != nil {
		code := "error"
		if errors.Is(err, irrd.ErrCircuitOpen) {
			code = "circuit_open"
			if metrics.PoliteThrottled != nil {
				metrics.PoliteThrottled.With(labelBackend, backend, "reason", "circuit_open").Add(1)
			}
		}

		count := max(batchSize, 1)
		metrics.QueriesTotal.With(labelBackend, backend, "command", cmdType, "reply_code", code).Add(float64(count))
		return
	}

	for i, request := range resps {
		c := cmdType
		if req != nil && i < len(req.Commands) {
			c = classifyIRRdCommand(req.Commands[i])
		}

		metrics.QueriesTotal.With(labelBackend, backend, "command", c, "reply_code", replyCodeLabel(request.Code)).Add(1)
	}
}

func batchTelemetryFields(req *irrd.BatchRequest) (string, string, int) {

	if req == nil {
		return labelUnknown, labelUnknown, 0
	}

	backend := req.Backend
	if backend == "" {
		backend = req.Addr
	}

	if backend == "" {
		backend = labelUnknown
	}

	batchSize := len(req.Commands)
	if batchSize == 0 {
		return backend, "empty", 0
	}

	return backend, classifyIRRdCommand(req.Commands[0]), batchSize
}

func classifyIRRdCommand(cmd string) string {

	switch {
	case strings.HasPrefix(cmd, "!i"):
		return "expand_set"

	case strings.HasPrefix(cmd, "!g"):
		return "routes_v4"

	case strings.HasPrefix(cmd, "!6"):
		return "routes_v6"

	case strings.HasPrefix(cmd, "!s"):
		return "sources"

	case strings.HasPrefix(cmd, "!n"):
		return "identify"

	default:
		return "other"
	}
}

func replyCodeLabel(code byte) string {

	switch code {
	case 'A':
		return "A"

	case 'C':
		return "C"

	case 'D':
		return "D"

	case 'E':
		return "E"

	case 'F':
		return "F"

	default:
		return labelUnknown
	}
}
