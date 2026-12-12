package expand

import (
	"context"
	"fmt"

	"github.com/jonreyna/bgpsieve/irrd"
)

// Engine is a stateless, concurrency-safe IRR expansion engine.
// A single Engine may be shared safely across goroutines.
type Engine struct {
	querier irrd.Querier
}

// NewEngine constructs an [Engine] backed by q.
// A nil querier is permitted when [Engine.Expand] is used exclusively with
// static prefixes or ranges; any query requiring IRRd access returns
// [ErrNilQuerier].
func NewEngine(q irrd.Querier) *Engine {
	return &Engine{querier: q}
}

// Expand resolves q's IRR objects into an immutable [RawResult] containing raw
// IPv4/IPv6 [radix.Tree] instances and the expanded [asn.Set].
//
// Static prefix-only queries and direct-ASN queries that require neither prefix
// expansion nor ASN validation complete without invoking the underlying
// [irrd.Querier].
func (engine *Engine) Expand(ctx context.Context, query *Query) (*RawResult, error) {

	if query == nil {
		return nil, fmt.Errorf("%w: nil query", ErrInvalidQuery)
	}

	if query.MaxDepth < 0 {
		return nil, fmt.Errorf("%w: negative max depth %d", ErrInvalidQuery, query.MaxDepth)
	}

	if query.MaxASNs < 0 {
		return nil, fmt.Errorf("%w: negative max ASNs %d", ErrInvalidQuery, query.MaxASNs)
	}

	ctx = irrd.WithWorkBudget(ctx)
	state := newExpandState(engine, query)
	if query.TrackRoots && len(query.Objects) > 1 {
		if err := state.expandRoots(ctx); err != nil {
			return nil, err
		}
	} else if err := state.expandInputs(ctx); err != nil {
		return nil, err
	}

	if state.q.ResolveUnknownOrigins {
		if err := state.resolveUnknownOrigins(ctx); err != nil {
			return nil, err
		}
	}

	return state.res, nil
}

// expandRoots isolates membership and source selection while sharing the
// output trees and range budget. Duplicate routes still satisfy both roots.
func (state *expandState) expandRoots(ctx context.Context) error {

	for _, object := range state.q.Objects {
		if err := ctx.Err(); err != nil {
			return err
		}

		query := *state.q
		query.Objects = []string{object}
		child := newExpandState(state.engine, &query)
		child.res.V4, child.res.V6, child.res.Origins = state.res.V4, state.res.V6, state.res.Origins
		child.expandedRangePrefixes = state.expandedRangePrefixes
		if err := child.expandInputs(ctx); err != nil {
			return err
		}

		state.expandedRangePrefixes = child.expandedRangePrefixes
		if (query.ExpandPrefixes && !child.suppliedPrefix) || (!query.ExpandPrefixes && child.res.ASNs.Empty()) {
			state.recordMissing(object)
		}

		for value := range child.res.ASNs.All() {
			state.res.ASNs.Add(value)
			if state.res.ASNs.AllocatedBytes() > maxBitmapBytes || state.res.ASNs.Len() > state.asnLimit() {
				return ErrTooManyASNs
			}
		}

		state.res.IRRdDuration += child.res.IRRdDuration
		state.res.IRRdQueries += child.res.IRRdQueries
		state.res.BFSWaves += child.res.BFSWaves
		state.res.SourcePins += child.res.SourcePins
		state.res.StoplistSkipped += child.res.StoplistSkipped
		state.res.PrunedASNs += child.res.PrunedASNs
	}

	return nil
}

func (state *expandState) expandInputs(ctx context.Context) error {

	if err := state.initStoplist(); err != nil {
		return err
	}

	if err := state.classifyInputs(ctx); err != nil {
		return err
	}

	if err := state.expandASSets(ctx); err != nil {
		return err
	}

	if err := state.expandRouteSets(ctx); err != nil {
		return err
	}

	return state.expandASNRoutes(ctx)
}
