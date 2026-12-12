package bgpsieve

import (
	"context"
	"fmt"
	"io"
	"slices"

	"github.com/jonreyna/bgpsieve/format"
)

// Renderer streams a transformed [Result] into a vendor-specific router or data
// syntax. Implementations MUST be stateless and concurrency-safe.
type Renderer interface {
	// Render writes the formatted output for res using vendor and opts to w.
	Render(ctx context.Context, w io.Writer, res *Result, vendor Vendor, opts *format.Options) error
}

// RendererChain composes an outer-to-inner chain of [RendererMiddleware]
// decorators into a single middleware.
func RendererChain(outer RendererMiddleware, others ...RendererMiddleware) RendererMiddleware {

	return func(next Renderer) Renderer {

		for _, mw := range slices.Backward(others) {
			next = mw(next)
		}

		return outer(next)
	}
}

// NewRenderer returns a [RendererFunc] backed by reg. When reg is nil,
// [format.DefaultRegistry] is used.
func NewRenderer(reg *format.Registry) RendererFunc {

	if reg == nil {
		reg = format.DefaultRegistry()
	}

	return RendererFunc(func(
		ctx context.Context,
		writer io.Writer,
		res *Result,
		vendor Vendor,
		opts *format.Options,
	) error {

		if err := ctx.Err(); err != nil {
			return err
		}

		if writer == nil {
			return ErrNilWriter
		}

		if res == nil {
			return ErrNilResult
		}

		if vendor == "" {
			vendor = VendorCisco
		}

		spec, ok := reg.Lookup(vendor)
		if !ok {
			return fmt.Errorf("%w: %q", format.ErrUnsupportedVendor, vendor)
		}

		return spec.Formatter.Format(ctx, writer, &format.Result{Origins: res.Origins,
			V4:   res.V4,
			V6:   res.V6,
			ASNs: res.ASNs,
		}, opts)
	})
}
