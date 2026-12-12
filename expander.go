package bgpsieve

import (
	"context"
	"slices"

	"github.com/jonreyna/bgpsieve/expand"
	"github.com/jonreyna/bgpsieve/irrd"
)

// Expander resolves IRR objects into an immutable [RawResult].
// Implementations MUST be safe for concurrent use across goroutines.
type Expander interface {
	// Expand executes the IRR expansion described by req.
	Expand(ctx context.Context, req *ExpandRequest) (*RawResult, error)
}

// ExpanderChain composes an outer-to-inner chain of [ExpanderMiddleware]
// decorators into a single middleware (matching Go kit's Chain convention).
func ExpanderChain(outer ExpanderMiddleware, others ...ExpanderMiddleware) ExpanderMiddleware {

	return func(next Expander) Expander {

		for _, mw := range slices.Backward(others) {
			next = mw(next)
		}

		return outer(next)
	}
}

// NewExpander returns the default stateless [ExpanderFunc] backed by q.
func NewExpander(q irrd.Querier) ExpanderFunc {

	eng := expand.NewEngine(q)
	return ExpanderFunc(func(ctx context.Context, req *ExpandRequest) (*RawResult, error) {

		if req == nil {
			return nil, ErrNilRequest
		}

		family := req.AddressFamily
		if family == "" {
			family = IPv4
		}

		raw, err := eng.Expand(ctx, &expand.Query{TrackRoots: req.TrackRoots,
			Backend:                  req.Backend,
			Addr:                     req.Addr,
			Sources:                  req.Sources,
			Objects:                  req.Objects,
			Stoplist:                 req.Stoplist,
			IncludeV4:                family == IPv4 || family == Mixed,
			IncludeV6:                family == IPv6 || family == Mixed,
			ExpandPrefixes:           req.ExpandPrefixes,
			ValidateASNs:             req.ValidateASNs,
			ASN32:                    req.ASN32,
			AllowAS23456:             req.AllowAS23456,
			AllowSpecialASNs:         req.AllowSpecialASNs,
			MaxLen:                   req.MaxLen,
			MaxDepth:                 req.MaxDepth,
			Sequential:               req.Sequential,
			ParseOptions:             req.ParseOptions,
			MaxExpandedRangePrefixes: req.MaxExpandedRangePrefixes,
			MaxASNs:                  req.MaxASNs,
			UseAQuery:                req.UseAQuery,
			UseServerExclude:         req.UseServerExclude,
			RequireOrigins:           req.RequireOrigins,
			ResolveUnknownOrigins:    req.ResolveUnknownOrigins,
		})
		return (*RawResult)(raw), err
	})
}
