package httpapi

import "context"

// RawCache is the minimal 2-method cache backend interface storing immutable
// vendor-agnostic [CachedExpansion] snapshots.
type RawCache interface {
	// Get retrieves a cached expansion by key, returning false when absent.
	Get(ctx context.Context, key string) (*CachedExpansion, bool)
	// Set stores val under key, evicting older entries if bounded.
	Set(ctx context.Context, key string, val *CachedExpansion)
}
