package format

import "io"

// Func adapts an ordinary function to satisfy [Interface].
type Func func(w io.Writer, res *Result, opts *Options) error

// Format implements [Interface] by invoking f.
func (f Func) Format(w io.Writer, res *Result, opts *Options) error {
	return f(w, res, opts)
}
