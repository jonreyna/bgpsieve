package httpapi

import (
	"bufio"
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
}

func (l *lazyPlainTextWriter) Write(p []byte) (int, error) {
	l.commitHeaders()
	return l.w.Write(p)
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
