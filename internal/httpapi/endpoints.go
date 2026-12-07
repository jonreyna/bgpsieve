package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/go-kit/kit/endpoint"
	"github.com/go-kit/kit/ratelimit"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/obs"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/radix"
	"github.com/jonreyna/bgpsieve/rpki"
)

// MiddlewareEndpointTrace instruments a Go kit [endpoint.Endpoint] with an OTel
// span, structured span events on rate-limit rejections, and error status recording.
func MiddlewareEndpointTrace(tracer trace.Tracer, name string) endpoint.Middleware {

	return func(next endpoint.Endpoint) endpoint.Endpoint {
		if tracer == nil {
			return next
		}

		return func(ctx context.Context, req any) (any, error) {
			attrs := []attribute.KeyValue{attribute.String("bgpsieve.endpoint", name)}
			if greq, ok := req.(*endpointGenerateRequest); ok && greq != nil {
				attrs = append(attrs,
					attribute.String("bgpsieve.vendor", string(resolvedVendor(&greq.request))),
					attribute.String("bgpsieve.generation", string(resolvedGeneration(&greq.request))),
				)
			}

			ctx, span := tracer.Start(ctx, "endpoint."+name,
				trace.WithSpanKind(trace.SpanKindInternal),
				trace.WithAttributes(attrs...),
			)

			defer span.End()

			resp, err := next(ctx, req)
			if err != nil {
				if errors.Is(err, ratelimit.ErrLimited) {
					span.AddEvent("ratelimit.rejected")
				}

				if isValidationErr(err) {
					span.AddEvent("request.validation_failed")
				}

				span.RecordError(err)
				span.SetStatus(codes.Error, err.Error())
			}

			return resp, err
		}
	}
}

// MiddlewareEndpointConcurrency enforces a bounded in-flight concurrency
// semaphore, failing fast with [ErrTooManyConcurrent] when saturated.
func MiddlewareEndpointConcurrency(maxConcurrent int) endpoint.Middleware {

	if maxConcurrent <= 0 {
		return func(next endpoint.Endpoint) endpoint.Endpoint { return next }
	}

	sem := make(chan struct{}, maxConcurrent)
	return func(next endpoint.Endpoint) endpoint.Endpoint {
		return func(ctx context.Context, req any) (any, error) {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				return next(ctx, req)

			default:
				return nil, ErrTooManyConcurrent
			}
		}
	}
}

// MiddlewareEndpointMetrics records canonical RED metrics (requests_total,
// request_duration_seconds, requests_in_flight) at the Go kit endpoint layer.
func MiddlewareEndpointMetrics(m *obs.ServiceMetrics, method string) endpoint.Middleware {

	return func(next endpoint.Endpoint) endpoint.Endpoint {
		if m == nil {
			return next
		}

		return func(ctx context.Context, req any) (any, error) {
			if m.InFlight != nil {
				m.InFlight.With("method", method).Add(1)
				defer m.InFlight.With("method", method).Add(-1)
			}

			start := time.Now()
			resp, err := next(ctx, req)
			elapsed := time.Since(start).Seconds()

			vendor, gen := extractVendorGen(req)
			status := classifyEndpointStatus(resp, err)
			if m.RequestDuration != nil {
				m.RequestDuration.With("method", method, "vendor", vendor, "generation", gen).Observe(elapsed)
			}

			if m.RequestsTotal != nil {
				m.RequestsTotal.With("method", method, "vendor", vendor, "generation", gen, "status", status).Add(1)
			}

			return resp, err
		}
	}
}

// MiddlewareEndpointLog emits the single canonical wide Info log per completed
// request (or Warn on rate-limit/validation rejections, Error on upstream failures).
func MiddlewareEndpointLog(logger *slog.Logger, method string) endpoint.Middleware {

	return func(next endpoint.Endpoint) endpoint.Endpoint {
		if logger == nil {
			return next
		}

		return func(ctx context.Context, req any) (any, error) {
			start := time.Now()
			resp, err := next(ctx, req)
			durMs := time.Since(start).Milliseconds()

			vendor, gen := extractVendorGen(req)
			status := classifyEndpointStatus(resp, err)
			if err != nil {
				logEndpointError(ctx, logger, method, vendor, gen, status, durMs, err)
				return nil, err
			}

			logEndpointSuccess(ctx, logger, method, vendor, gen, status, durMs, resp)
			return resp, nil
		}
	}
}

func makeGenerateEndpoint(exp bgpsieve.Expander, xform bgpsieve.Transformer) endpoint.Endpoint {

	return func(ctx context.Context, request any) (any, error) {
		greq, ok := request.(*endpointGenerateRequest)
		if !ok || greq == nil {
			return nil, bgpsieve.ErrNilRequest
		}

		tel := requestTelemetryFromContext(ctx)
		if tel != nil {
			tel.vendor = string(resolvedVendor(&greq.request))
			tel.generation = string(resolvedGeneration(&greq.request))
		}

		ctx, info := withCacheCallInfo(ctx)
		raw, err := exp.Expand(ctx, greq.request.ExpandRequest())
		if err != nil {
			return nil, err
		}

		rev := info.revision
		if rev == "" {
			rev = computeRawRevision(raw)
		}

		etag := computeRequestETag(rev, greq.rpkiRevision, &greq.request, greq.accept)
		if etagMatches(greq.ifNoneMatch, etag) {
			if tel != nil {
				tel.cacheStatus = info.status.HeaderValue()
			}

			return &endpointGenerateResponse{
				request:         greq.request,
				accept:          greq.accept,
				etag:            etag,
				cacheStatus:     info.status,
				notModified:     true,
				publicCacheable: greq.publicCacheable,
			}, nil
		}

		res, err := xform.Transform(ctx, raw, greq.request.TransformOptions())
		if err != nil {
			return nil, err
		}

		if err := greq.request.CheckMissing(raw, res); err != nil {
			return nil, err
		}

		if tel != nil {
			tel.cacheStatus = info.status.HeaderValue()
			tel.prefixesV4 = res.Stats.IPv4Prefixes
			tel.prefixesV6 = res.Stats.IPv6Prefixes
			tel.asns = res.Stats.ASNs
			tel.irrdQueries = res.Stats.IRRdQueries
		}

		return &endpointGenerateResponse{
			request:         greq.request,
			result:          res,
			accept:          greq.accept,
			etag:            etag,
			cacheStatus:     info.status,
			publicCacheable: greq.publicCacheable,
		}, nil
	}
}

func extractVendorGen(req any) (vendor, gen string) {

	greq, ok := req.(*endpointGenerateRequest)
	if !ok || greq == nil {
		return "unknown", "unknown"
	}

	return string(resolvedVendor(&greq.request)), string(resolvedGeneration(&greq.request))
}

func classifyEndpointStatus(resp any, err error) string {

	if err == nil {
		if gresp, ok := resp.(*endpointGenerateResponse); ok && gresp != nil && gresp.notModified {
			return "304"
		}

		return "200"
	}

	switch {
	case isValidationErr(err) || errors.Is(err, expander.ErrInvalidObject) || errors.Is(err, irrd.ErrInvalidSource):
		return "400"

	case errors.Is(err, bgpsieve.ErrObjectMissing) || errors.Is(err, bgpsieve.ErrAllInvalid):
		return "404"

	case errors.Is(err, ratelimit.ErrLimited) || errors.Is(err, ErrTooManyConcurrent):
		return "429"

	case isLimitExceededErr(err):
		return "422"

	case errors.Is(err, context.DeadlineExceeded):
		return "504"

	case errors.Is(err, irrd.ErrCircuitOpen) || errors.Is(err, rpki.ErrStaleData):
		return "503"

	default:
		return "502"
	}
}

func isLimitExceededErr(err error) bool {

	return errors.Is(err, ErrLimitExceeded) ||
		errors.Is(err, bgpsieve.ErrPrefixLimitExceeded) ||
		errors.Is(err, radix.ErrRangeTooLarge) ||
		errors.Is(err, expander.ErrTooManyASNs) ||
		errors.Is(err, irrd.ErrPayloadTooLarge) ||
		errors.Is(err, format.ErrOutputLimitExceeded)
}

func logEndpointError(ctx context.Context, logger *slog.Logger, method, vendor, gen, status string, durMs int64, err error) {

	attrs := []slog.Attr{
		slog.String("method", method),
		slog.String("vendor", vendor),
		slog.String("generation", gen),
		slog.String("status", status),
		slog.Int64("duration_ms", durMs),
		slog.Any("error", err),
	}

	if status == "400" || status == "422" || status == "429" {
		logger.LogAttrs(ctx, slog.LevelWarn, "request rejected", attrs...)
		return
	}

	logger.LogAttrs(ctx, slog.LevelError, "request failed", attrs...)
}

func logEndpointSuccess(ctx context.Context, logger *slog.Logger, method, vendor, gen, status string, durMs int64, resp any) {

	v4, v6, asns, queries := 0, 0, 0, 0
	cacheStatus := "MISS"
	if gresp, ok := resp.(*endpointGenerateResponse); ok && gresp != nil {
		cacheStatus = gresp.cacheStatus.HeaderValue()
		if gresp.result != nil {
			v4 = gresp.result.Stats.IPv4Prefixes
			v6 = gresp.result.Stats.IPv6Prefixes
			asns = gresp.result.Stats.ASNs
			queries = gresp.result.Stats.IRRdQueries
		}
	}

	logger.InfoContext(ctx, "request completed",
		slog.String("method", method),
		slog.String("vendor", vendor),
		slog.String("generation", gen),
		slog.String("status", status),
		slog.Int("prefixes_v4", v4),
		slog.Int("prefixes_v6", v6),
		slog.Int("asns", asns),
		slog.Int("irrd_queries", queries),
		slog.String("cache_status", cacheStatus),
		slog.Int64("duration_ms", durMs),
	)
}
