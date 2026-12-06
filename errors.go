package bgpsieve

import "errors"

var (
	// ErrNilRequest indicates that a nil [*Request] or [*ExpandRequest] was supplied.
	ErrNilRequest = errors.New("bgpsieve: nil request")
	// ErrNilRawResult indicates that a nil [*RawResult] was passed to [Transformer.Transform].
	ErrNilRawResult = errors.New("bgpsieve: nil raw result")
	// ErrNilResult indicates that a nil [*Result] was passed to [Renderer.Render].
	ErrNilResult = errors.New("bgpsieve: nil result")
	// ErrNilWriter indicates that a nil [io.Writer] was passed to [Renderer.Render]
	// or [Generator.Generate].
	ErrNilWriter = errors.New("bgpsieve: nil writer")
	// ErrPrefixLimitExceeded indicates that the post-transform prefix count
	// exceeded [TransformOptions.MaxPrefixes].
	ErrPrefixLimitExceeded = errors.New("bgpsieve: prefix limit exceeded")
	// ErrObjectMissing indicates that a requested IRR object was not found or
	// expanded to an empty result when [Request.FailOnMissing] was set.
	ErrObjectMissing = errors.New("bgpsieve: object missing")
)
