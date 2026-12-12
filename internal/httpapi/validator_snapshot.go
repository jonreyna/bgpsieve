package httpapi

import "github.com/jonreyna/bgpsieve/rpki"

// The immutable table owns the corresponding source and freshness timestamps.
type validatorSnapshot struct {
	table  *rpki.Table
	digest string
}
