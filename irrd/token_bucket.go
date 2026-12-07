package irrd

import (
	"context"
	"sync"
	"time"
)

type tokenBucket struct {
	mu       sync.Mutex
	rate     float64
	burst    float64
	tokens   float64
	lastTime time.Time
}

func newTokenBucket(rps float64, burst int) *tokenBucket {
	b := float64(max(burst, 1))
	return &tokenBucket{rate: rps, burst: b, tokens: b, lastTime: time.Now()}
}

func (tb *tokenBucket) wait(ctx context.Context, onThrottle func(context.Context, time.Duration)) error {

	if tb.rate <= 0 {
		return nil
	}

	for {
		tb.mu.Lock()
		now := time.Now()
		if elapsed := now.Sub(tb.lastTime).Seconds(); elapsed > 0 {
			tb.tokens = min(tb.burst, tb.tokens+elapsed*tb.rate)
			tb.lastTime = now
		}

		if tb.tokens >= 1.0 {
			tb.tokens -= 1.0
			tb.mu.Unlock()
			return nil
		}

		waitDur := max(time.Duration(((1.0-tb.tokens)/tb.rate)*float64(time.Second)), time.Millisecond)
		tb.mu.Unlock()

		if onThrottle != nil {
			onThrottle(ctx, waitDur)
		}

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()

		case <-timer.C:
		}
	}
}
