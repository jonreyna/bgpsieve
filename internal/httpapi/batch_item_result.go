package httpapi

import (
	"github.com/jonreyna/bgpsieve"
)

// BatchItemResult pairs an input index with either a rendered [GenerateResponse]
// or a structured RFC 9457 [BatchProblem] when that item failed.
type BatchItemResult struct {
	// Index is the zero-based position of the item in [BatchRequest.Requests].
	Index int `json:"index"`
	// ETag is the computed entity tag for the rendered item when it succeeded.
	ETag string `json:"etag,omitempty"`
	// CacheStatus reports HIT, MISS, or STALE for the item's raw IRR expansion.
	CacheStatus string `json:"cache_status,omitempty"`
	// Result holds the generated filter payload when the item succeeded.
	Result *GenerateResponse `json:"result,omitempty"`
	// Error holds RFC 9457 problem details when the item failed.
	Error *BatchProblem `json:"error,omitempty"`

	// filter supplies Result's prefix entries, which are streamed when the
	// batch is encoded; nil for failed items and AS-mode results.
	filter *bgpsieve.Result
}
