package httpapi

import (
	"github.com/jonreyna/bgpsieve"
)

type endpointGenerateRequest struct {
	request             bgpsieve.Request
	rpkiRevision        string
	rendererVersion     string
	accept              string
	method, ifNoneMatch string
	publicCacheable     bool
}
