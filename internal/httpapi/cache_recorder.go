package httpapi

type cacheRecorder interface {
	recordOutcome(status CacheStatus)
}
