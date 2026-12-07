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

func (bucket *tokenBucket) wait(ctx context.Context, onThrottle func(context.Context, time.Duration)) error {

	if bucket.rate <= 0 {
		return nil
	}

	for {
		bucket.mu.Lock()
		now := time.Now()
		if elapsed := now.Sub(bucket.lastTime).Seconds(); elapsed > 0 {
			bucket.tokens = min(bucket.burst, bucket.tokens+elapsed*bucket.rate)
			bucket.lastTime = now
		}

		if bucket.tokens >= 1.0 {
			bucket.tokens -= 1.0
			bucket.mu.Unlock()
			return nil
		}

		waitDur := max(time.Duration(((1.0-bucket.tokens)/bucket.rate)*float64(time.Second)), time.Millisecond)
		bucket.mu.Unlock()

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
