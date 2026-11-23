package obs

import (
	"context"
	"errors"
	"io"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
)

// MiddlewareExpanderTrace wraps a [bgpsieve.Expander] with an OpenTelemetry
// span and structured domain span events ("trace logs").
func MiddlewareExpanderTrace(tracer trace.Tracer) bgpsieve.MiddlewareExpander {

	return func(next bgpsieve.Expander) bgpsieve.Expander {
		if tracer == nil {
			return next
		}

		return bgpsieve.ExpanderFunc(func(ctx context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			attrs := expandSpanAttributes(req)
			ctx, span := tracer.Start(ctx, "bgpsieve.Expand",
				trace.WithSpanKind(trace.SpanKindInternal),
				trace.WithAttributes(attrs...),
			)

			defer span.End()

			raw, err := next.Expand(ctx, req)
			if err != nil {
				span.RecordError(err)
				span.SetStatus(codes.Error, err.Error())
				return nil, err
			}

			recordExpandEvents(span, raw)
			return raw, nil
		})
	}
}

func expandSpanAttributes(req *bgpsieve.ExpandRequest) []attribute.KeyValue {

	if req == nil {
		return nil
	}

	backend := req.Backend
	if backend == "" {
		backend = req.Addr
	}

	return []attribute.KeyValue{
		attribute.String("bgpsieve.backend", backend),
		attribute.StringSlice("bgpsieve.sources", req.Sources),
		attribute.String("bgpsieve.af", string(req.AddressFamily)),
		attribute.Int("bgpsieve.object_count", len(req.Objects)),
		attribute.Int("bgpsieve.max_depth", req.MaxDepth),
	}
}

func recordExpandEvents(span trace.Span, raw *bgpsieve.RawResult) {

	if raw == nil {
		return
	}

	v4, v6, asns := rawCounts(raw)
	if raw.IRRdQueries == 0 {
		span.AddEvent("expander.static_only_no_dial")
	}

	if raw.SourcePins > 0 {
		span.AddEvent("expander.source_pinned", trace.WithAttributes(
			attribute.Int("bgpsieve.source_pins", raw.SourcePins),
		))
	}

	if raw.BFSWaves > 0 {
		span.AddEvent("expander.bfs.completed", trace.WithAttributes(
			attribute.Int("bgpsieve.bfs_waves", raw.BFSWaves),
		))
	}

	if raw.StoplistSkipped > 0 {
		span.AddEvent("expander.stoplist.skipped", trace.WithAttributes(
			attribute.Int("bgpsieve.count", raw.StoplistSkipped),
		))
	}

	if raw.PrunedASNs > 0 {
		span.AddEvent("expander.asn_validation.pruned", trace.WithAttributes(
			attribute.Int("bgpsieve.removed_count", raw.PrunedASNs),
		))
	}

	span.AddEvent("expander.completed", trace.WithAttributes(
		attribute.Int("bgpsieve.ipv4_prefixes", v4),
		attribute.Int("bgpsieve.ipv6_prefixes", v6),
		attribute.Int("bgpsieve.asns", asns),
		attribute.Int("bgpsieve.irrd_queries", raw.IRRdQueries),
	))
}

// MiddlewareTransformerTrace wraps a [bgpsieve.Transformer] with an OpenTelemetry
// span and compression/limit span events.
func MiddlewareTransformerTrace(tracer trace.Tracer) bgpsieve.MiddlewareTransformer {

	return func(next bgpsieve.Transformer) bgpsieve.Transformer {
		if tracer == nil {
			return next
		}

		return bgpsieve.TransformerFunc(func(ctx context.Context, raw *bgpsieve.RawResult, opts *bgpsieve.TransformOptions) (*bgpsieve.Result, error) {
			var o bgpsieve.TransformOptions
			if opts != nil {
				o = *opts
			}

			ctx, span := tracer.Start(ctx, "bgpsieve.Transform",
				trace.WithSpanKind(trace.SpanKindInternal),
				trace.WithAttributes(
					attribute.Bool("bgpsieve.aggregate", o.Aggregate),
					attribute.Bool("bgpsieve.hyperaggregate", o.HyperAggregate),
					attribute.Int("bgpsieve.refine_low", int(o.RefineLow)),
					attribute.Int("bgpsieve.refine_high", int(o.RefineHigh)),
					attribute.Bool("bgpsieve.strip_bogons", o.StripBogons),
					attribute.Int("bgpsieve.max_prefixes", o.MaxPrefixes),
				),
			)

			defer span.End()

			res, err := next.Transform(ctx, raw, opts)
			if err != nil {
				if errors.Is(err, bgpsieve.ErrPrefixLimitExceeded) {
					span.AddEvent("radix.max_prefixes.exceeded", trace.WithAttributes(
						attribute.Int("bgpsieve.limit", o.MaxPrefixes),
					))
				}

				span.RecordError(err)
				span.SetStatus(codes.Error, err.Error())
				return nil, err
			}

			recordTransformEvents(span, &o, res)
			return res, nil
		})
	}
}

func recordTransformEvents(span trace.Span, o *bgpsieve.TransformOptions, res *bgpsieve.Result) {

	if res == nil {
		return
	}

	if res.Stats.BogonsStripped > 0 {
		span.AddEvent("radix.bogons.stripped", trace.WithAttributes(
			attribute.Int("bgpsieve.count", res.Stats.BogonsStripped),
		))
	}

	if o.RefineLow > 0 || o.RefineHigh > 0 {
		span.AddEvent("radix.refine.completed")
	}

	if o.Aggregate || o.HyperAggregate {
		before := res.Stats.BeforeAggregateV4 + res.Stats.BeforeAggregateV6
		after := res.Stats.IPv4Prefixes + res.Stats.IPv6Prefixes
		reductionPct := 0.0
		if before > 0 {
			reductionPct = float64(before-after) * 100.0 / float64(before)
		}

		span.AddEvent("radix.aggregate.completed", trace.WithAttributes(
			attribute.Int("bgpsieve.before_entries", before),
			attribute.Int("bgpsieve.after_entries", after),
			attribute.Float64("bgpsieve.reduction_pct", reductionPct),
		))
	}

	if o.HyperAggregate {
		span.AddEvent("radix.hyperaggregate.completed")
	}
}

// MiddlewareRendererTrace wraps a [bgpsieve.Renderer] with an OpenTelemetry
// span recording vendor attributes and bytes streamed.
func MiddlewareRendererTrace(tracer trace.Tracer) bgpsieve.MiddlewareRenderer {

	return func(next bgpsieve.Renderer) bgpsieve.Renderer {
		if tracer == nil {
			return next
		}

		return bgpsieve.RendererFunc(func(ctx context.Context, w io.Writer, res *bgpsieve.Result, vendor bgpsieve.Vendor, opts *format.Options) error {
			genName := ""
			listName := ""
			asWidth := 0
			if opts != nil {
				genName = string(opts.Generation)
				listName = opts.Name
				asWidth = opts.ASWidth
			}

			ctx, span := tracer.Start(ctx, "bgpsieve.Render",
				trace.WithSpanKind(trace.SpanKindInternal),
				trace.WithAttributes(
					attribute.String("bgpsieve.vendor", string(vendor)),
					attribute.String("bgpsieve.generation", genName),
					attribute.String("bgpsieve.name", listName),
					attribute.Int("bgpsieve.as_width", asWidth),
				),
			)

			defer span.End()

			cw := &countingWriter{w: w}
			var target io.Writer
			if w != nil {
				target = cw
			}

			if err := next.Render(ctx, target, res, vendor, opts); err != nil {
				span.RecordError(err)
				span.SetStatus(codes.Error, err.Error())
				return err
			}

			entries := 0
			if res != nil {
				entries = res.Stats.IPv4Prefixes + res.Stats.IPv6Prefixes
			}

			span.AddEvent("format.completed", trace.WithAttributes(
				attribute.Int64("bgpsieve.bytes_written", cw.n),
				attribute.Int("bgpsieve.entries_emitted", entries),
			))

			return nil
		})
	}
}

// MiddlewareQuerierTrace wraps an [irrd.Querier] with an OpenTelemetry client
// span and wire-reply anomaly/completion events.
func MiddlewareQuerierTrace(tracer trace.Tracer) irrd.MiddlewareQuerier {

	return func(next irrd.Querier) irrd.Querier {
		if tracer == nil {
			return next
		}

		return irrd.QuerierFunc(func(ctx context.Context, req *irrd.BatchRequest) ([]irrd.Response, error) {
			backend, cmdType, batchSize := batchTelemetryFields(req)
			pipelined := req != nil && !req.Sequential

			ctx, span := tracer.Start(ctx, "irrd.QueryBatch",
				trace.WithSpanKind(trace.SpanKindClient),
				trace.WithAttributes(
					attribute.String("irrd.backend", backend),
					attribute.String("irrd.command", cmdType),
					attribute.Int("irrd.batch_size", batchSize),
					attribute.Bool("irrd.pipelined", pipelined),
				),
			)

			defer span.End()

			resps, err := next.QueryBatch(ctx, req)
			if err != nil {
				if errors.Is(err, irrd.ErrCircuitOpen) {
					span.AddEvent("irrd.circuit.open")
				}

				span.RecordError(err)
				span.SetStatus(codes.Error, err.Error())
				return nil, err
			}

			recordQuerierEvents(span, req, resps)
			return resps, nil
		})
	}
}

func recordQuerierEvents(span trace.Span, req *irrd.BatchRequest, resps []irrd.Response) {

	tokens := 0
	payloadBytes := 0
	for i, r := range resps {
		tokens += len(r.Tokens)
		payloadBytes += r.PayloadBytes
		if r.Code == 'E' || r.Code == 'F' {
			cmd := ""
			if req != nil && i < len(req.Commands) {
				cmd = req.Commands[i]
			}

			span.AddEvent("irrd.reply.anomaly", trace.WithAttributes(
				attribute.String("irrd.reply_code", replyCodeLabel(r.Code)),
				attribute.String("irrd.query", cmd),
				attribute.String("irrd.message", r.Message),
			))
		}
	}

	span.AddEvent("irrd.batch.completed", trace.WithAttributes(
		attribute.Int("irrd.tokens_received", tokens),
		attribute.Int("irrd.payload_bytes", payloadBytes),
	))
}
