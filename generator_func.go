package bgpsieve

import (
	"context"
	"io"
)

// GeneratorFunc adapts an ordinary function to satisfy [Generator].
type GeneratorFunc func(ctx context.Context, req *Request, w io.Writer) (*Result, error)

// Generate implements [Generator] by invoking f.
func (f GeneratorFunc) Generate(ctx context.Context, req *Request, w io.Writer) (*Result, error) {
	return f(ctx, req, w)
}
