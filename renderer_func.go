package bgpsieve

import (
	"context"
	"io"

	"github.com/jonreyna/bgpsieve/format"
)

// RendererFunc adapts an ordinary function to satisfy [Renderer].
type RendererFunc func(ctx context.Context, w io.Writer, res *Result, vendor Vendor, opts *format.Options) error

// Render implements [Renderer] by invoking f.
func (apply RendererFunc) Render(
	ctx context.Context,
	w io.Writer,
	res *Result,
	vendor Vendor,
	opts *format.Options,
) error {
	return apply(ctx, w, res, vendor, opts)
}
