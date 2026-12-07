package irrd

import (
	"context"
	"slices"
)

// Querier executes an ordered batch of IRRd commands and returns one [Response]
// per input command in FIFO order.
//
// Implementations (such as [*Client] and [*Pool]) own connection lifecycle via
// [io.Closer] separately from this 1-method request interface.
type Querier interface {
	// QueryBatch executes req's ordered IRRd commands and returns one [Response]
	// per command in FIFO order.
	QueryBatch(ctx context.Context, req *BatchRequest) ([]Response, error)
}

// QuerierChain composes multiple [QuerierMiddleware] decorators into a single
// middleware that executes outer first, followed by others in slice order.
func QuerierChain(outer QuerierMiddleware, others ...QuerierMiddleware) QuerierMiddleware {

	return func(next Querier) Querier {

		for _, mw := range slices.Backward(others) {
			next = mw(next)
		}

		return outer(next)
	}
}
