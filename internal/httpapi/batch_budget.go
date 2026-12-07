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
func (budget *batchBudget) takePrefixes(count int) error {

	if budget.prefixes == nil || count == 0 {
		return nil
	}

	if budget.prefixes.Add(-int64(count)) < 0 {
		budget.prefixes.Add(int64(count))
		return fmt.Errorf("%w: batch items together exceed %d prefixes", ErrLimitExceeded, budget.maxPrefixes)
	}

	return nil
}

// returnPrefixes gives back n prefixes an item took but won't emit.
func (budget *batchBudget) returnPrefixes(n int) {

	if budget.prefixes != nil {
		budget.prefixes.Add(int64(n))
	}
}
