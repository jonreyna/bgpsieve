package httpapi

import (
	"time"

	"github.com/jonreyna/bgpsieve"
)

// CachedExpansion stores an immutable raw IRR expansion alongside freshness,
// stale-if-error bounds, and invalidation metadata.
type CachedExpansion struct {
	// Raw is the immutable expansion result (cloned by Transformer before mutation).
	Raw *bgpsieve.RawResult
	// Revision is an opaque content/version digest used to derive request ETags.
	Revision string
	// StoredAt is the UTC timestamp when this expansion was stored.
	StoredAt time.Time
	// ExpiresAt is the timestamp after which the entry is no longer fresh.
	ExpiresAt time.Time
	// StaleUntil is the timestamp until which the entry may be served stale on error.
	StaleUntil time.Time
	// Backend is the logical IRRd backend name for targeted invalidation.
	Backend string
	// Objects stores normalized uppercase object identifiers for targeted invalidation.
	Objects []string
}
