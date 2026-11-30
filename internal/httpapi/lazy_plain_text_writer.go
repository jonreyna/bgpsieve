package httpapi

import (
	"bufio"
	"fmt"
	"net/http"
)

// lazyPlainTextWriter wraps an [http.ResponseWriter] and defers committing
// Content-Type: text/plain and HTTP 200 headers until the first bytes are
// actually written to the underlying ResponseWriter (either when the pooled
// bufio.Writer overflows its 32 KiB buffer or when Commit/Flush runs).
type lazyPlainTextWriter struct {
	w               http.ResponseWriter
	etag            string
	cacheStatus     CacheStatus
	publicCacheable bool
	committed       bool
	maxBytes        int
	written         int
}

func (l *lazyPlainTextWriter) Write(p []byte) (int, error) {

	if l.maxBytes > 0 && l.written+len(p) > l.maxBytes {
		return 0, fmt.Errorf("%w: streamed output exceeds %d byte limit", ErrLimitExceeded, l.maxBytes)
	}

	l.commitHeaders()
	n, err := l.w.Write(p)
	l.written += n
	return n, err
}

func (l *lazyPlainTextWriter) commitHeaders() {

	if l.committed {
		return
	}

	l.committed = true
	setCacheResponseHeaders(l.w, l.etag, l.cacheStatus, l.publicCacheable)
	l.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	l.w.WriteHeader(http.StatusOK)
}

func (l *lazyPlainTextWriter) flush(bw *bufio.Writer) (int, error) {
	buffered := bw.Buffered()
	l.commitHeaders()
	return buffered, bw.Flush()
}
