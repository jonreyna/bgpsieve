package httpapi

import (
	"github.com/jonreyna/bgpsieve"
)

type endpointGenerateRequest struct {
	request             bgpsieve.Request
	rpkiRevision        uint64
	accept              string
	method, ifNoneMatch string
	publicCacheable     bool
}
