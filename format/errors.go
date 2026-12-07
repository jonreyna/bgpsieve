package format

import "errors"

var (
	// ErrUnsupportedVendor indicates that a requested [Vendor] is not registered.
	ErrUnsupportedVendor = errors.New("unsupported vendor")
	// ErrUnsupportedGeneration indicates that a [Vendor] does not support the
	// requested [Generation] mode.
	ErrUnsupportedGeneration = errors.New("unsupported generation")
	// ErrInvalidFormat indicates that a user-defined -F format string contains
	// an unknown specifier or incomplete escape sequence.
	ErrInvalidFormat = errors.New("invalid format")
	// ErrInvalidMatchEscape indicates that a Juniper -M match string contains an
	// unsupported backslash escape sequence.
	ErrInvalidMatchEscape = errors.New("invalid match escape")
	// ErrInvalidName indicates an [Options.Name] that [ValidateName] refuses.
	ErrInvalidName = errors.New("invalid name")
	// ErrInvalidMatch indicates an [Options.Match] that [ValidateMatch] refuses.
	ErrInvalidMatch = errors.New("invalid match")
	// ErrNilResult indicates that a nil [*Result] was passed to [Interface.Format].
	ErrNilResult = errors.New("nil result")
	// ErrDuplicateVendor indicates an attempt to register a [Vendor] that already
	// exists in a [Registry].
	ErrDuplicateVendor = errors.New("duplicate vendor")
	// ErrInvalidTemplate indicates that a runtime .tmpl plugin file is invalid or
	// fails parsing.
	ErrInvalidTemplate = errors.New("invalid template")
	// ErrOutputLimitExceeded indicates that a [Template] exceeded its
	// maximum output byte ceiling.
	ErrOutputLimitExceeded = errors.New("output limit exceeded")
)
