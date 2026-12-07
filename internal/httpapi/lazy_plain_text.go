package httpapi

import (
	"bufio"
	"fmt"
	"net/http"
)

// lazyPlainText wraps an [http.ResponseWriter] and defers committing
// Content-Type: text/plain and HTTP 200 headers until the first bytes are
// actually written to the underlying ResponseWriter (either when the pooled
// bufio.Writer overflows its 32 KiB buffer or when Commit/Flush runs).
type lazyPlainText struct {
	w               http.ResponseWriter
	etag            string
	cacheStatus     CacheStatus
	publicCacheable bool
	committed       bool
	maxBytes        int
	written         int
}

// Write commits text/plain 200 headers on the first write and enforces maxBytes.
func (writer *lazyPlainText) Write(data []byte) (int, error) {

	if writer.maxBytes > 0 && writer.written+len(data) > writer.maxBytes {
		return 0, fmt.Errorf("%w: streamed output exceeds %d byte limit", ErrLimitExceeded, writer.maxBytes)
	}

	writer.commitHeaders()
	written, err := writer.w.Write(data)
	writer.written += written
	if err != nil {
		return written, fmt.Errorf("write plain text response: %w", err)
	}

	return written, nil
}

func (writer *lazyPlainText) commitHeaders() {

	if writer.committed {
		return
	}

	writer.committed = true
	setCacheResponseHeaders(writer.w, writer.etag, writer.cacheStatus, writer.publicCacheable)
	writer.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.w.WriteHeader(http.StatusOK)
}

// flush writes what bw still holds and commits the headers if no write has
// yet. A limit error on the final bytes leaves the headers uncommitted when
// nothing was sent before, so the caller can still answer with a problem.
func (writer *lazyPlainText) flush(bw *bufio.Writer) (int, error) {

	buffered := bw.Buffered()
	if err := bw.Flush(); err != nil {
		return buffered, fmt.Errorf("flush plain text response: %w", err)
	}

	writer.commitHeaders()
	return buffered, nil
}
