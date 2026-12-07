package httpapi

import (
	"fmt"
	"sync/atomic"
)

// batchBudget holds the limits a batch's items draw on together, so a batch
// can't get around a per-request ceiling by splitting the work into items.
type batchBudget struct {
	// renderBytes is what's left of maxBatchTotalRenderBytes.
	renderBytes atomic.Int64
	// prefixes is what's left of maxPrefixes; nil means no shared cap.
	prefixes *atomic.Int64
	// maxPrefixes is the starting prefix budget, for error messages.
	maxPrefixes int
}

// takePrefixes draws n prefixes from the budget. It fails with
// [ErrLimitExceeded], and draws nothing, when fewer than n are left.
func (b *batchBudget) takePrefixes(n int) error {

	if b.prefixes == nil || n == 0 {
		return nil
	}

	if b.prefixes.Add(-int64(n)) < 0 {
		b.prefixes.Add(int64(n))
		return fmt.Errorf("%w: batch items together exceed %d prefixes", ErrLimitExceeded, b.maxPrefixes)
	}

	return nil
}

// returnPrefixes gives back n prefixes an item took but won't emit.
func (b *batchBudget) returnPrefixes(n int) {

	if b.prefixes != nil {
		b.prefixes.Add(int64(n))
	}
}
