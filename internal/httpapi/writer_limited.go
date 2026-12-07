package httpapi

import (
	"fmt"
	"io"
)

// writerLimited passes writes through to w until maxBytes have been written,
// then fails every write with [ErrLimitExceeded]. It bounds a streamed JSON
// body the way [limitedBuffer] bounds a buffered one.
type writerLimited struct {
	w        io.Writer
	maxBytes int
	written  int
}

func newWriterLimited(w io.Writer, maxBytes int) *writerLimited {
	return &writerLimited{w: w, maxBytes: maxBytes}
}

func (l *writerLimited) Write(p []byte) (int, error) {

	if l.written+len(p) > l.maxBytes {
		return 0, fmt.Errorf("%w: JSON response exceeds %d byte limit", ErrLimitExceeded, l.maxBytes)
	}

	n, err := l.w.Write(p)
	l.written += n
	return n, err
}
