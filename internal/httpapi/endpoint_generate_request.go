package httpapi

import (
	"github.com/jonreyna/bgpsieve"
)

type endpointGenerateRequest struct {
	request         bgpsieve.Request
	rpkiRevision    uint64
	accept          string
	ifNoneMatch     string
	publicCacheable bool
}
