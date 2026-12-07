package bgpsieve

import (
	"context"
	"io"
)

// GeneratorFunc adapts an ordinary function to satisfy [Generator].
type GeneratorFunc func(ctx context.Context, req *Request, w io.Writer) (*Result, error)

// Generate implements [Generator] by invoking f.
func (apply GeneratorFunc) Generate(ctx context.Context, req *Request, w io.Writer) (*Result, error) {
	return apply(ctx, req, w)
}
