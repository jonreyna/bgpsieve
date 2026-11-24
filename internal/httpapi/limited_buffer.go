package httpapi

import (
	"bytes"
	"fmt"
)

const maxJSONRenderBytes = 16 << 20 // 16 MiB cap on buffered JSON config rendering

// limitedBuffer wraps a [bytes.Buffer] and rejects writes exceeding maxBytes
// with [ErrLimitExceeded] so huge custom formats or prefix lists cannot OOM RAM.
type limitedBuffer struct {
	buf      bytes.Buffer
	maxBytes int
}

func newLimitedBuffer(maxBytes int) *limitedBuffer {
	if maxBytes <= 0 {
		maxBytes = maxJSONRenderBytes
	}

	return &limitedBuffer{maxBytes: maxBytes}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {

	if b.buf.Len()+len(p) > b.maxBytes {
		return 0, fmt.Errorf("%w: rendered output exceeds %d byte limit", ErrLimitExceeded, b.maxBytes)
	}

	return b.buf.Write(p)
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}
