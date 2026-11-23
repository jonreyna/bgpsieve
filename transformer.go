package bgpsieve

import (
	"context"
	"fmt"
	"slices"

	"github.com/jonreyna/bgpsieve/radix"
)

// Transformer clones an immutable [RawResult] and applies post-expansion prefix
// transforms (bogon stripping, refinement, aggregation, hyperaggregation, and
// router TCAM prefix limits).
type Transformer interface {
	// Transform returns a new [Result] with transforms from opts applied.
	Transform(ctx context.Context, raw *RawResult, opts *TransformOptions) (*Result, error)
}

// TransformerChain composes an outer-to-inner chain of [MiddlewareTransformer]
// decorators into a single middleware.
func TransformerChain(outer MiddlewareTransformer, others ...MiddlewareTransformer) MiddlewareTransformer {

	return func(next Transformer) Transformer {
		for _, mw := range slices.Backward(others) {
			next = mw(next)
		}

		return outer(next)
	}
}

// DefaultTransformer returns the standard stateless [Transformer].
// It deep-clones raw's trees and ASN set before mutating them so cached
// [RawResult] instances remain concurrency-safe and immutable.
func DefaultTransformer() Transformer {
	return TransformerFunc(defaultTransform)
}

func defaultTransform(ctx context.Context, raw *RawResult, opts *TransformOptions) (*Result, error) {

	if raw == nil {
		return nil, ErrNilRawResult
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var o TransformOptions
	if opts != nil {
		o = *opts
	}

	v4 := raw.V4.Clone()
	v6 := raw.V6.Clone()
	asns := raw.ASNs.Clone()

	stats := ExpansionStats{
		IRRdQueries:     raw.IRRdQueries,
		IRRdDuration:    raw.IRRdDuration,
		BFSWaves:        raw.BFSWaves,
		StoplistSkipped: raw.StoplistSkipped,
		PrunedASNs:      raw.PrunedASNs,
		SourcePins:      raw.SourcePins,
	}

	if o.StripBogons {
		stats.BogonsStripped = stripTreeBogons(v4) + stripTreeBogons(v6)
	}

	applyRefine(v4, 32, o.RefineLow, o.RefineHigh)
	applyRefine(v6, 128, o.RefineLow, o.RefineHigh)

	stats.BeforeAggregateV4 = countActiveEntries(v4)
	stats.BeforeAggregateV6 = countActiveEntries(v6)

	if o.Aggregate || o.HyperAggregate {
		if v4 != nil {
			v4.Aggregate()
		}

		if v6 != nil {
			v6.Aggregate()
		}
	}

	if o.HyperAggregate {
		if v4 != nil {
			v4.HyperAggregate()
		}

		if v6 != nil {
			v6.HyperAggregate()
		}
	}

	stats.IPv4Prefixes = countActiveEntries(v4)
	stats.IPv6Prefixes = countActiveEntries(v6)
	totalPrefixes := stats.IPv4Prefixes + stats.IPv6Prefixes

	if o.MaxPrefixes > 0 && totalPrefixes > o.MaxPrefixes {
		return nil, fmt.Errorf("%w: %d prefixes exceeds limit %d", ErrPrefixLimitExceeded, totalPrefixes, o.MaxPrefixes)
	}

	stats.SuggestedMaxPrefix = computeSuggestedMaxPrefix(totalPrefixes)
	if asns != nil {
		stats.ASNs = asns.Len()
	}

	return &Result{
		V4:    v4,
		V6:    v6,
		ASNs:  asns,
		Stats: stats,
	}, nil
}

func stripTreeBogons(t *radix.Tree) int {
	if t == nil {
		return 0
	}

	return t.StripBogons()
}

func applyRefine(t *radix.Tree, defaultMax, refineLow, refineHigh uint8) {

	if t == nil || (refineLow == 0 && refineHigh == 0) {
		return
	}

	hi := refineHigh
	if hi == 0 {
		hi = defaultMax
	}

	t.Refine(hi)
	if refineLow > 0 {
		t.RefineLow(refineLow)
	}
}

func countActiveEntries(t *radix.Tree) int {

	if t == nil {
		return 0
	}

	n := 0
	for range t.Entries() {
		n++
	}

	return n
}
