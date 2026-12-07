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
func (e *Engine) Expand(ctx context.Context, q *Query) (*RawResult, error) {

	if q == nil {
		return nil, fmt.Errorf("%w: nil query", ErrInvalidQuery)
	}

	if q.MaxDepth < 0 {
		return nil, fmt.Errorf("%w: negative max depth %d", ErrInvalidQuery, q.MaxDepth)
	}

	if q.MaxASNs < 0 {
		return nil, fmt.Errorf("%w: negative max ASNs %d", ErrInvalidQuery, q.MaxASNs)
	}

	st := newExpandState(e, q)
	if err := st.initStoplist(); err != nil {
		return nil, err
	}

	if err := st.classifyInputs(); err != nil {
		return nil, err
	}

	if err := st.expandASSets(ctx); err != nil {
		return nil, err
	}

	if err := st.expandRouteSets(ctx); err != nil {
		return nil, err
	}

	if err := st.expandASNRoutes(ctx); err != nil {
		return nil, err
	}

	if st.q.ResolveUnknownOrigins {
		if err := st.resolveUnknownOrigins(ctx); err != nil {
			return nil, err
		}
	}

	return st.res, nil
}
