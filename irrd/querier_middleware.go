package irrd

import (
	"context"
	"errors"
	"sync"
)

// QuerierMiddleware decorates a 1-method [Querier] with cross-cutting behavior
// such as politeness throttling, observability, or logging.
type QuerierMiddleware func(Querier) Querier

// QuerierMiddlewarePolite wraps a [Querier] with isolated per-backend stdlib
// token-bucket rate limiting, concurrency caps, and a 3-state single-probe
// circuit breaker.
//
// State is keyed by req.Backend (falling back to req.Addr), so an outage or
// burst on one IRRd mirror never trips the breaker or consumes tokens for
// another mirror.
func QuerierMiddlewarePolite(cfg PoliteConfig) QuerierMiddleware {

	var (
		lock     sync.Mutex
		backends = make(map[string]*backendPolite)
	)

	getBackend := func(name string) *backendPolite {

		lock.Lock()
		defer lock.Unlock()
		bpVal, ok := backends[name]
		if !ok {
			bpVal = &backendPolite{
				name: name,
				cfg:  cfg,
				tb:   newTokenBucket(cfg.RequestsPerSecond, cfg.Burst),
				sem:  make(chan struct{}, max(cfg.MaxConcurrent, 1)),
			}

			backends[name] = bpVal
		}

		return bpVal
	}

	return func(next Querier) Querier {

		return QuerierFunc(func(ctx context.Context, req *BatchRequest) ([]Response, error) {

			key := ""
			if req != nil {
				key = req.Backend
				if key == "" {
					key = req.Addr
				}
			}

			return getBackend(key).do(ctx, req, next)
		})
	}
}

func isClientInputError(err error) bool {

	return errors.Is(err, ErrInvalidSource) ||
		errors.Is(err, ErrInvalidCommand) ||
		errors.Is(err, ErrExcludeUnsupported) ||
		errors.Is(err, ErrNoData) ||
		errors.Is(err, ErrKeyNotFound) ||
		errors.Is(err, ErrPayloadTooLarge)
}
