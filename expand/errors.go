package expand

import "errors"

var (
	// ErrInvalidQuery indicates that a [Query] is nil or contains invalid parameters.
	ErrInvalidQuery = errors.New("invalid query")
	// ErrInvalidObject indicates that an input object or stoplist entry is
	// malformed, uses an unsupported address family, or contains disallowed
	// control characters.
	ErrInvalidObject = errors.New("invalid object")
	// ErrTooManyASNs indicates that expansion exceeded [Query.MaxASNs].
	ErrTooManyASNs = errors.New("too many asns")
	// ErrNilQuerier indicates that an IRRd query was required, but the [Engine]
	// was constructed with a nil [irrd.Querier].
	ErrNilQuerier = errors.New("nil querier")
)
