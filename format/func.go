package format

import (
	"context"
	"io"
)

// Func adapts an ordinary function to satisfy [Interface].
type Func func(ctx context.Context, w io.Writer, res *Result, opts *Options) error

// Format implements [Interface] by invoking f.
func (apply Func) Format(ctx context.Context, w io.Writer, res *Result, opts *Options) error {
	return apply(ctx, w, res, opts)
}
