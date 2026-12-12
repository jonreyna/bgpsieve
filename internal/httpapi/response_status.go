package httpapi

import (
	"fmt"
	"net/http"
)

type responseStatus struct {
	http.ResponseWriter
	status int
}

// Unwrap exposes the underlying writer to http.ResponseController.
func (recorder *responseStatus) Unwrap() http.ResponseWriter { return recorder.ResponseWriter }

// WriteHeader captures the initial HTTP status code before forwarding it.
func (recorder *responseStatus) WriteHeader(code int) {

	if recorder.status == 0 {
		recorder.status = code
	}

	recorder.ResponseWriter.WriteHeader(code)
}

// Write records an implicit 200 OK status before writing response bytes.
func (recorder *responseStatus) Write(data []byte) (int, error) {

	if recorder.status == 0 {
		recorder.status = http.StatusOK
	}

	n, err := recorder.ResponseWriter.Write(data)
	if err != nil {
		return n, fmt.Errorf("write HTTP response: %w", err)
	}

	return n, nil
}

func (recorder *responseStatus) statusCode() int {

	if recorder.status == 0 {
		return http.StatusOK
	}

	return recorder.status
}
