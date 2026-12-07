package httpapi

import (
	"github.com/jonreyna/bgpsieve"
)

type endpointGenerateResponse struct {
	request         bgpsieve.Request
	result          *bgpsieve.Result
	accept          string
	etag            string
	cacheStatus     CacheStatus
	notModified     bool
	publicCacheable bool
}
