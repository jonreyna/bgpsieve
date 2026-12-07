package bgpsieve

import "fmt"

// ErrorValidation describes a request configuration error detected by
// [Request.Validate].
type ErrorValidation struct {
	// Field identifies the invalid request field or option name.
	Field string
	// Reason is a human-readable explanation of why the field is invalid.
	Reason string
	// Err optionally wraps an underlying sentinel error.
	Err error
}

// Error implements the error interface.
func (e *ErrorValidation) Error() string {

	if e.Err != nil {
		if e.Reason != "" {
			return fmt.Sprintf("invalid %s: %s: %v", e.Field, e.Reason, e.Err)
		}

		return fmt.Sprintf("invalid %s: %v", e.Field, e.Err)
	}

	return fmt.Sprintf("invalid %s: %s", e.Field, e.Reason)
}

// Unwrap returns the underlying error wrapped by e, if any.
func (e *ErrorValidation) Unwrap() error {
	return e.Err
}
