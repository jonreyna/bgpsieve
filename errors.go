package bgpsieve

import (
	"errors"

	"github.com/jonreyna/bgpsieve/expand"
)

var (
	// ErrNilExpander indicates a missing expansion implementation.
	ErrNilExpander = errors.New("nil expander")
	// ErrInvalidObject identifies invalid input objects.
	ErrInvalidObject = expand.ErrInvalidObject
	// ErrTooManyASNs indicates an expansion exceeded the configured count.
	ErrTooManyASNs = expand.ErrTooManyASNs
	// ErrNilRequest indicates that a nil [*Request] or [*ExpandRequest] was supplied.
	ErrNilRequest = errors.New("nil request")
	// ErrNilRawResult indicates that a nil [*RawResult] was passed to [Transformer.Transform].
	ErrNilRawResult = errors.New("nil raw result")
	// ErrNilResult indicates that a nil [*Result] was passed to [Renderer.Render].
	ErrNilResult = errors.New("nil result")
	// ErrNilWriter indicates that a nil [io.Writer] was passed to [Renderer.Render]
	// or [Generator.Generate].
	ErrNilWriter = errors.New("nil writer")
	// ErrPrefixLimitExceeded indicates that the post-transform prefix count
	// exceeded [TransformOptions.MaxPrefixes].
	ErrPrefixLimitExceeded = errors.New("prefix limit exceeded")
	// ErrObjectMissing indicates that a requested IRR object was not found or
	// expanded to an empty result when [Request.FailOnMissing] was set.
	ErrObjectMissing = errors.New("object missing")
	// ErrMissingOrigins indicates that RPKI pruning was requested for a
	// [RawResult] without an origin index, so no route could be validated.
	ErrMissingOrigins = errors.New("missing origins")
	// ErrAllInvalid indicates that RPKI pruning dropped every prefix when
	// [Request.FailOnMissing] was set, so the objects themselves were found
	// but nothing they hold survived validation.
	ErrAllInvalid = errors.New("all invalid")
)
