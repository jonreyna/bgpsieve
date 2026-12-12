package httpapi

import (
	"context"
	"testing"
	"time"
)

func TestRefreshBackoff(t *testing.T) {
	t.Parallel()
	const interval = 18 * time.Second
	var retry time.Duration
	for _, want := range []time.Duration{5 * time.Second, 10 * time.Second, interval, interval} {
		retry = refreshBackoff(interval, retry, context.DeadlineExceeded)
		got := nextRefresh(interval, retry)
		if retry != want || got > want || got < want*3/4 {
			t.Fatalf("retry=%s delay=%s want=%s", retry, got, want)
		}
	}
	if got := nextRefresh(interval, refreshBackoff(interval, retry, nil)); got != interval {
		t.Fatal(got)
	}
}
