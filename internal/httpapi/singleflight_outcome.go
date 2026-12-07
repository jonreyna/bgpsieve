package httpapi

type singleflightOutcome struct {
	entry       *CachedExpansion
	stale       *CachedExpansion
	upstreamErr error
	fromHit     bool
}
