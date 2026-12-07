package httpapi

import (
	"bytes"
	"fmt"
	"sync/atomic"
)

const (
	maxJSONRenderBytes       = 16 << 20 // 16 MiB cap on buffered JSON config rendering
	maxBatchTotalRenderBytes = 16 << 20 // 16 MiB aggregate cap across all items in one batch
	maxPlainTextRenderBytes  = 64 << 20 // 64 MiB cap on streamed text/plain output
	maxJSONResponseBytes     = 64 << 20 // 64 MiB cap on a streamed JSON body, single or batch
)

// bufferLimited wraps a [bytes.Buffer] and rejects writes exceeding maxBytes
// (or an optional shared batch byte budget) with [ErrLimitExceeded] so huge
// custom formats, batches, or prefix lists cannot OOM RAM.
type bufferLimited struct {
	buf             bytes.Buffer
	maxBytes        int
	sharedRemaining *atomic.Int64
}

func newBufferLimited(maxBytes int) *bufferLimited {
	return newBufferLimitedShared(maxBytes, nil)
}

func newBufferLimitedShared(maxBytes int, sharedRemaining *atomic.Int64) *bufferLimited {

	if maxBytes <= 0 {
		maxBytes = maxJSONRenderBytes
	}

	return &bufferLimited{
		maxBytes:        maxBytes,
		sharedRemaining: sharedRemaining,
	}
}

// Write appends data to the buffer while enforcing per-buffer and shared byte caps.
func (buffer *bufferLimited) Write(data []byte) (int, error) {

	if buffer.buf.Len()+len(data) > buffer.maxBytes {
		return 0, fmt.Errorf("%w: rendered output exceeds %d byte limit", ErrLimitExceeded, buffer.maxBytes)
	}

	if buffer.sharedRemaining != nil {
		if buffer.sharedRemaining.Add(-int64(len(data))) < 0 {
			buffer.sharedRemaining.Add(int64(len(data)))
			return 0, fmt.Errorf("%w: batch rendered output exceeds %d byte limit", ErrLimitExceeded, maxBatchTotalRenderBytes)
		}
	}

	n, err := buffer.buf.Write(data)
	if err != nil {
		return n, fmt.Errorf("write limited buffer: %w", err)
	}

	return n, nil
}

// String returns the accumulated buffer contents.
func (buffer *bufferLimited) String() string {
	return buffer.buf.String()
}
