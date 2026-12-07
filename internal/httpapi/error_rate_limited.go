package httpapi

import (
	"errors"
	"time"

	"github.com/go-kit/kit/ratelimit"
)

// errorRateLimited is a per-IP rate-limit rejection. It matches
// [ratelimit.ErrLimited] with errors.Is and carries how long the client must
// wait, which becomes the Retry-After header.
type errorRateLimited struct {
	retryAfter time.Duration
}

// Error implements error using the underlying rate-limit message.
func (rateErr *errorRateLimited) Error() string { return ratelimit.ErrLimited.Error() }

// Unwrap returns [ratelimit.ErrLimited] so callers can match with errors.Is.
func (rateErr *errorRateLimited) Unwrap() error { return ratelimit.ErrLimited }

// retryAfterSeconds returns the Retry-After value, in whole seconds, for a 429
// caused by err: the wait an [errorRateLimited] carries, rounded up so a client
// that obeys it is never early, and one second for anything else, such as a
// full concurrency semaphore that frees up as soon as a request finishes.
func retryAfterSeconds(err error) int64 {

	var limitErr *errorRateLimited
	if !errors.As(err, &limitErr) || limitErr.retryAfter <= 0 {
		return 1
	}

	return int64((limitErr.retryAfter + time.Second - 1) / time.Second)
}
