package obs

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/irrd"
)

// MiddlewareExpanderMetrics records domain-specific prefix and ASN distribution
// histograms for completed IRR expansions. RED metrics are owned by the HTTP
// endpoint layer so counters never overlap.
func MiddlewareExpanderMetrics(m *ServiceMetrics) bgpsieve.MiddlewareExpander {

	return func(next bgpsieve.Expander) bgpsieve.Expander {
		if m == nil {
			return next
		}

		return bgpsieve.ExpanderFunc(func(ctx context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			raw, err := next.Expand(ctx, req)
			if err == nil && raw != nil {
				observeExpanderMetrics(m, req, raw)
			}

			return raw, err
		})
	}
}

func observeExpanderMetrics(m *ServiceMetrics, req *bgpsieve.ExpandRequest, raw *bgpsieve.RawResult) {

	v4, v6, asns := rawCounts(raw)
	if m.PrefixesCount != nil {
		if raw.V4 != nil {
			m.PrefixesCount.With("family", "ipv4").Observe(float64(v4))
		}

		if raw.V6 != nil {
			m.PrefixesCount.With("family", "ipv6").Observe(float64(v6))
		}
	}

	if m.ASNsCount != nil {
		genLabel := "as"
		if req != nil && req.ExpandPrefixes {
			genLabel = "prefix"
		}

		m.ASNsCount.With("generation", genLabel).Observe(float64(asns))
	}
}

// MiddlewareQuerierMetrics records upstream IRRd command counts, reply-code
// breakdowns, and batch latency histograms on [IRRdMetrics].
func MiddlewareQuerierMetrics(m *IRRdMetrics) irrd.MiddlewareQuerier {

	return func(next irrd.Querier) irrd.Querier {
		if m == nil {
			return next
		}

		return irrd.QuerierFunc(func(ctx context.Context, req *irrd.BatchRequest) ([]irrd.Response, error) {
			start := time.Now()
			resps, err := next.QueryBatch(ctx, req)
			observeQuerierMetrics(m, req, resps, err, time.Since(start).Seconds())
			return resps, err
		})
	}
}

func observeQuerierMetrics(m *IRRdMetrics, req *irrd.BatchRequest, resps []irrd.Response, err error, elapsed float64) {

	backend, cmdType, batchSize := batchTelemetryFields(req)
	if m.QueryDuration != nil {
		m.QueryDuration.With("backend", backend, "command", cmdType).Observe(elapsed)
	}

	if m.QueriesTotal == nil {
		return
	}

	if err != nil {
		code := "error"
		if errors.Is(err, irrd.ErrCircuitOpen) {
			code = "circuit_open"
			if m.PoliteThrottled != nil {
				m.PoliteThrottled.With("backend", backend, "reason", "circuit_open").Add(1)
			}
		}

		count := max(batchSize, 1)
		m.QueriesTotal.With("backend", backend, "command", cmdType, "reply_code", code).Add(float64(count))
		return
	}

	for i, r := range resps {
		c := cmdType
		if req != nil && i < len(req.Commands) {
			c = classifyIRRdCommand(req.Commands[i])
		}

		m.QueriesTotal.With("backend", backend, "command", c, "reply_code", replyCodeLabel(r.Code)).Add(1)
	}
}

func batchTelemetryFields(req *irrd.BatchRequest) (backend, cmdType string, batchSize int) {

	if req == nil {
		return "unknown", "unknown", 0
	}

	backend = req.Backend
	if backend == "" {
		backend = req.Addr
	}

	if backend == "" {
		backend = "unknown"
	}

	batchSize = len(req.Commands)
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
		return "unknown"
	}
}
