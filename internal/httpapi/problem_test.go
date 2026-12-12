package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLocalLimitIsNotAnUpstreamFailure(t *testing.T) {
	t.Parallel()
	err := &errorRateLimited{retryAfter: time.Second}
	if isStaleEligibleError(err) {
		t.Error("served stale result for exhausted local capacity")
	}
	if got := toBatchProblem(err); got.Status != http.StatusTooManyRequests {
		t.Errorf("local capacity status=%d", got.Status)
	}
}

func TestClientCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	writer := httptest.NewRecorder()
	encodeProblemJSON(ctx, ctx.Err(), writer)
	if writer.Body.Len() != 0 {
		t.Fatalf("wrote to disconnected client: %d", writer.Code)
	}
}

func TestStaleResponseAndErrorsBypassCaches(t *testing.T) {
	t.Parallel()
	stale := httptest.NewRecorder()
	setCacheResponseHeaders(stale, `"old"`, CacheStatusStale, true)
	if stale.Header().Get("Warning") == "" || stale.Header().Get("Cache-Control") != "private, no-store" {
		t.Errorf("unexpected stale headers %v", stale.Header())
	}
	missing := httptest.NewRecorder()
	writeProblem(missing, http.StatusNotFound, "not_found", "missing object")
	if missing.Header().Get("Cache-Control") != "private, no-store" {
		t.Errorf("missing object could be cached: %v", missing.Header())
	}
}
