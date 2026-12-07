package irrd

import "context"

// QuerierFunc adapts an ordinary function to satisfy [Querier].
type QuerierFunc func(ctx context.Context, req *BatchRequest) ([]Response, error)

// QueryBatch calls f(ctx, req).
func (apply QuerierFunc) QueryBatch(ctx context.Context, req *BatchRequest) ([]Response, error) {
	return apply(ctx, req)
}
