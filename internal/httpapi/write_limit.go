package httpapi

import (
	"fmt"
	"io"
)

// writeLimit passes writes through to w until maxBytes have been written,
// then fails every write with [ErrLimitExceeded]. It bounds a streamed JSON
// body the way [bufferLimited] bounds a buffered one.
type writeLimit struct {
	w        io.Writer
	maxBytes int
	written  int
}

func newWriteLimit(w io.Writer, maxBytes int) *writeLimit {
	return &writeLimit{w: w, maxBytes: maxBytes}
}

// Write forwards data to the underlying writer while enforcing maxBytes.
func (limit *writeLimit) Write(data []byte) (int, error) {

	if limit.written+len(data) > limit.maxBytes {
		return 0, fmt.Errorf("%w: JSON response exceeds %d byte limit", ErrLimitExceeded, limit.maxBytes)
	}

	written, err := limit.w.Write(data)
	limit.written += written
	if err != nil {
		return written, fmt.Errorf("write limited JSON response: %w", err)
	}

	return written, nil
}
