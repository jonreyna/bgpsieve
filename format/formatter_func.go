package format

import "io"

// FormatterFunc adapts an ordinary function to satisfy [Formatter].
type FormatterFunc func(w io.Writer, res *Result, opts *Options) error

// Format implements [Formatter] by invoking f.
func (f FormatterFunc) Format(w io.Writer, res *Result, opts *Options) error {
	return f(w, res, opts)
}
