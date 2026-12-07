package httpapi

import (
	"context"
	"net/http"
)

// abortResponse records err on the request's telemetry and panics with
// [http.ErrAbortHandler], which makes net/http reset the connection without
// finishing the body. Call it once the status line is sent and the body can't
// be completed, so the client sees a broken transfer instead of a clean 200
// with a truncated filter.
func abortResponse(ctx context.Context, err error) {

	if tel := requestTelemetryFromContext(ctx); tel != nil {
		tel.err = err
		tel.aborted = true
	}

	panic(http.ErrAbortHandler)
}
