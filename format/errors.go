package format

import "errors"

var (
	// ErrUnsupportedVendor indicates that a requested [Vendor] is not registered.
	ErrUnsupportedVendor = errors.New("format: unsupported vendor")
	// ErrUnsupportedGeneration indicates that a [Vendor] does not support the
	// requested [Generation] mode.
	ErrUnsupportedGeneration = errors.New("format: unsupported generation mode")
	// ErrInvalidFormat indicates that a user-defined -F format string contains
	// an unknown specifier or incomplete escape sequence.
	ErrInvalidFormat = errors.New("format: invalid custom format string")
	// ErrInvalidMatchEscape indicates that a Juniper -M match string contains an
	// unsupported backslash escape sequence.
	ErrInvalidMatchEscape = errors.New("format: invalid match escape sequence")
	// ErrInvalidName indicates an [Options.Name] that [ValidateName] refuses.
	ErrInvalidName = errors.New("format: invalid name")
	// ErrInvalidMatch indicates an [Options.Match] that [ValidateMatch] refuses.
	ErrInvalidMatch = errors.New("format: invalid match")
	// ErrNilResult indicates that a nil [*Result] was passed to [Interface.Format].
	ErrNilResult = errors.New("format: nil result")
	// ErrDuplicateVendor indicates an attempt to register a [Vendor] that already
	// exists in a [Registry].
	ErrDuplicateVendor = errors.New("format: duplicate vendor")
	// ErrInvalidTemplate indicates that a runtime .tmpl plugin file is invalid or
	// fails parsing.
	ErrInvalidTemplate = errors.New("format: invalid template plugin")
	// ErrOutputLimitExceeded indicates that a [TemplateFormatter] exceeded its
	// maximum output byte ceiling.
	ErrOutputLimitExceeded = errors.New("format: template output limit exceeded")
)
