package format

import (
	"context"
	"io"
)

// Interface renders an expanded BGP policy [Result] into a vendor-specific
// configuration or data syntax.
//
// Implementations MUST be stateless and safe for concurrent invocation from
// multiple goroutines.
type Interface interface {
	// Format writes the rendered policy output for res and opts to w.
	Format(ctx context.Context, w io.Writer, res *Result, opts *Options) error
}
