package httpapi

// CacheFilter scopes targeted cache invalidation for DELETE /v1/cache.
// Empty fields match all entries.
type CacheFilter struct {
	// Backend restricts invalidation to entries from this backend when non-empty.
	Backend string
	// Object restricts invalidation to entries containing this object when non-empty.
	Object string
}
