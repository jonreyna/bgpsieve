package bgpsieve

import "context"

// TransformerFunc adapts an ordinary function to satisfy [Transformer].
type TransformerFunc func(ctx context.Context, raw *RawResult, opts *TransformOptions) (*Result, error)

// Transform implements [Transformer] by invoking f.
func (apply TransformerFunc) Transform(ctx context.Context, raw *RawResult, opts *TransformOptions) (*Result, error) {
	return apply(ctx, raw, opts)
}
