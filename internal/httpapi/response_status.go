package httpapi

import "net/http"

type responseStatus struct {
	http.ResponseWriter
	status int
}

// WriteHeader captures the initial HTTP status code before forwarding it.
func (r *responseStatus) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}

	r.ResponseWriter.WriteHeader(code)
}

// Write records an implicit 200 OK status before writing response bytes.
func (r *responseStatus) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}

	return r.ResponseWriter.Write(p)
}

func (r *responseStatus) statusCode() int {
	if r.status == 0 {
		return http.StatusOK
	}

	return r.status
}
