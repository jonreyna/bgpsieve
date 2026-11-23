package bgpsieve

import "context"

// ExpanderFunc adapts an ordinary function to satisfy [Expander].
type ExpanderFunc func(ctx context.Context, req *ExpandRequest) (*RawResult, error)

// Expand implements [Expander] by invoking f.
func (f ExpanderFunc) Expand(ctx context.Context, req *ExpandRequest) (*RawResult, error) {
	return f(ctx, req)
}
