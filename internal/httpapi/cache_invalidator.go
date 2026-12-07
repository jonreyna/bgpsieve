package httpapi

import "context"

// CacheInvalidator is an optional 1-method interface implemented by cache
// backends supporting administrative invalidation (DELETE /v1/cache).
type CacheInvalidator interface {
	// Invalidate removes entries matching filter and returns the removed count.
	Invalidate(ctx context.Context, filter CacheFilter) int
}
