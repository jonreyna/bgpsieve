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
func (validationErr *ErrorValidation) Error() string {

	if validationErr.Err != nil {
		if validationErr.Reason != "" {
			return fmt.Sprintf("invalid %s: %s: %v", validationErr.Field, validationErr.Reason, validationErr.Err)
		}

		return fmt.Sprintf("invalid %s: %v", validationErr.Field, validationErr.Err)
	}

	return fmt.Sprintf("invalid %s: %s", validationErr.Field, validationErr.Reason)
}

// Unwrap returns the underlying error wrapped by e, if any.
func (validationErr *ErrorValidation) Unwrap() error {
	return validationErr.Err
}
