package bgpsieve

import "fmt"

// ErrorPrefixLimit reports a violation of the configured prefix ceiling.
type ErrorPrefixLimit struct {
	// Count is the number of entries after transformation.
	Count int
	// Limit is the requested maximum.
	Limit int
}

// Error describes the observed count and configured ceiling.
func (failure *ErrorPrefixLimit) Error() string {
	return fmt.Sprintf("%v: %d prefixes exceeds limit %d", ErrPrefixLimitExceeded, failure.Count, failure.Limit)
}

// Unwrap identifies the violation as [ErrPrefixLimitExceeded].
func (*ErrorPrefixLimit) Unwrap() error { return ErrPrefixLimitExceeded }
