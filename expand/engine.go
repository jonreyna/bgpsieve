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

	state := newExpandState(engine, query)
	if err := state.initStoplist(); err != nil {
		return nil, err
	}

	if err := state.classifyInputs(); err != nil {
		return nil, err
	}

	if err := state.expandASSets(ctx); err != nil {
		return nil, err
	}

	if err := state.expandRouteSets(ctx); err != nil {
		return nil, err
	}

	if err := state.expandASNRoutes(ctx); err != nil {
		return nil, err
	}

	if state.q.ResolveUnknownOrigins {
		if err := state.resolveUnknownOrigins(ctx); err != nil {
			return nil, err
		}
	}

	return state.res, nil
}
