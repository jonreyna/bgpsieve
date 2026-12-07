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

// limitedBuffer wraps a [bytes.Buffer] and rejects writes exceeding maxBytes
// (or an optional shared batch byte budget) with [ErrLimitExceeded] so huge
// custom formats, batches, or prefix lists cannot OOM RAM.
type limitedBuffer struct {
	buf             bytes.Buffer
	maxBytes        int
	sharedRemaining *atomic.Int64
}

func newLimitedBuffer(maxBytes int) *limitedBuffer {
	return newSharedLimitedBuffer(maxBytes, nil)
}

func newSharedLimitedBuffer(maxBytes int, sharedRemaining *atomic.Int64) *limitedBuffer {

	if maxBytes <= 0 {
		maxBytes = maxJSONRenderBytes
	}

	return &limitedBuffer{
		maxBytes:        maxBytes,
		sharedRemaining: sharedRemaining,
	}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {

	if b.buf.Len()+len(p) > b.maxBytes {
		return 0, fmt.Errorf("%w: rendered output exceeds %d byte limit", ErrLimitExceeded, b.maxBytes)
	}

	if b.sharedRemaining != nil {
		if b.sharedRemaining.Add(-int64(len(p))) < 0 {
			b.sharedRemaining.Add(int64(len(p)))
			return 0, fmt.Errorf("%w: batch rendered output exceeds %d byte limit", ErrLimitExceeded, maxBatchTotalRenderBytes)
		}
	}

	return b.buf.Write(p)
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}
