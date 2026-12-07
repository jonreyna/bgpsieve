package httpapi

type memoryCacheItem struct {
	key   string
	val   *CachedExpansion
	bytes int64
}
