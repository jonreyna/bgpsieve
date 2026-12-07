package irrd

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Pool is a concurrency-safe, source-aware persistent IRRd connection pool.
//
// Because IRRd's !s<sources> handshake mutates session state, idle connections
// are bucketed strictly by (normalizedAddr, canonicalSources) so sources never
// bleed across callers. A global MaxTotalConns cap with LRU eviction across
// idle buckets prevents rotating arbitrary source combinations from exhausting
// file descriptors.
//
// Pool satisfies [Querier] and [io.Closer].
type Pool struct {
	cfg PoolConfig

	mu          sync.Mutex
	closed      bool
	buckets     map[poolKey][]*pooledConn
	idleLRU     *list.List // front = MRU, back = LRU
	activeConns int
	counts      map[string]*backendCounts
	notify      chan struct{}
}

// NewPool creates an initialized IRRd connection [*Pool] with defaults applied
// to zero fields in cfg. Passing nil uses all default settings.
func NewPool(cfg *PoolConfig) *Pool {

	return &Pool{
		cfg:     cfg.withDefaults(),
		buckets: make(map[poolKey][]*pooledConn),
		idleLRU: list.New(),
		counts:  make(map[string]*backendCounts),
		notify:  make(chan struct{}),
	}
}

// QueryBatch checks out (or dials) a connection matching (req.Addr, req.Sources),
// executes req.Commands, and returns the connection to the pool if healthy.
func (pool *Pool) QueryBatch(ctx context.Context, req *BatchRequest) ([]Response, error) {

	if req == nil || len(req.Commands) == 0 {
		return nil, nil
	}

	normAddr, err := NormalizeAddr(req.Addr)
	if err != nil {
		return nil, err
	}

	canonSources, err := CanonicalSources(req.Sources)
	if err != nil {
		return nil, err
	}

	backend := req.Backend
	if backend == "" {
		backend = normAddr
	}

	key := poolKey{addr: normAddr, sources: canonSources}
	for attempt := range 2 {
		pooled, reused, err := pool.acquire(ctx, key, backend, req.Sources)
		if err != nil {
			return nil, err
		}

		responses, queryErr := pooled.client.QueryBatch(ctx, &BatchRequest{
			Backend:     backend,
			Addr:        normAddr,
			ExcludeSets: req.ExcludeSets,
			Commands:    req.Commands,
			Sequential:  req.Sequential,
		})

		if queryErr != nil {
			pool.discard(pooled, "error")
			if attempt == 0 && reused && isRetryableStaleConnErr(queryErr) && ctx.Err() == nil {
				continue
			}

			return nil, queryErr
		}

		if pooled.client.Broken() {
			pool.discard(pooled, "error")
			return responses, nil
		}

		pool.release(pooled)
		return responses, nil
	}

	return nil, context.Canceled
}

// Close closes every idle connection in p cleanly (sending !q\n) and prevents
// future checkouts. Active connections are closed when returned.
func (pool *Pool) Close() error {

	pool.mu.Lock()
	if pool.closed {
		pool.mu.Unlock()
		return nil
	}

	pool.closed = true
	var toClose []*pooledConn
	for elem := pool.idleLRU.Front(); elem != nil; elem = elem.Next() {
		if pc, ok := elem.Value.(*pooledConn); ok {
			toClose = append(toClose, pc)
			bc := pool.countsFor(pc.backend)
			bc.idle--
		}
	}

	pool.idleLRU.Init()
	clear(pool.buckets)
	pool.signalWaitersLocked()
	pool.mu.Unlock()

	var firstErr error
	for _, pc := range toClose {
		if err := pc.client.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}

// String returns a concise diagnostic summary of the pool state.
func (pool *Pool) String() string {

	pool.mu.Lock()
	defer pool.mu.Unlock()
	return fmt.Sprintf(
		"irrd.Pool(active=%d, idle=%d, buckets=%d)",
		pool.activeConns, pool.idleLRU.Len(), len(pool.buckets),
	)
}

func (pool *Pool) acquire(
	ctx context.Context,
	key poolKey,
	backend string,
	rawSources []string,
) (*pooledConn, bool, error) {

	for {
		cand, evicted, needDial, waitCh, acqErr := pool.tryAcquireLocked(key, backend)
		pool.closeEvicted(evicted)

		if acqErr != nil {
			return nil, false, acqErr
		}

		if cand != nil {
			return cand, true, nil
		}

		if needDial {
			fresh, dialErr := pool.dialReserved(ctx, key, backend, rawSources)
			return fresh, false, dialErr
		}

		select {
		case <-waitCh:

		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

func (pool *Pool) tryAcquireLocked(
	key poolKey,
	backend string,
) (*pooledConn, []evictedConn, bool, <-chan struct{}, error) {

	pool.mu.Lock()
	defer pool.mu.Unlock()

	if pool.closed {
		return nil, nil, false, nil, ErrPoolClosed
	}

	var evicted []evictedConn
	now := time.Now()

	// 1. Try reusing an existing idle connection from the matching bucket.
	for listSlice := pool.buckets[key]; len(listSlice) > 0; listSlice = pool.buckets[key] {
		lastIdx := len(listSlice) - 1
		cand := listSlice[lastIdx]
		listSlice[lastIdx] = nil
		pool.buckets[key] = listSlice[:lastIdx]
		if len(pool.buckets[key]) == 0 {
			delete(pool.buckets, key)
		}

		pool.idleLRU.Remove(cand.lruElem)
		cand.lruElem = nil

		counts := pool.countsFor(cand.backend)
		counts.idle--

		if pool.isExpiredLocked(cand, now) || cand.client.Broken() {
			evicted = append(evicted, evictedConn{
				pc:      cand,
				reason:  "ttl",
				backend: cand.backend,
				active:  counts.active,
				idle:    counts.idle,
			})

			continue
		}

		pool.activeConns++
		counts.active++
		if pool.cfg.OnConnectionsChange != nil {
			evicted = append(evicted, evictedConn{
				backend: cand.backend,
				active:  counts.active,
				idle:    counts.idle,
			})
		}

		return cand, evicted, false, nil, nil
	}

	// 2. If global pool capacity is full, evict the least-recently-used idle conn.
	if pool.activeConns+pool.idleLRU.Len() >= pool.cfg.MaxTotalConns && pool.idleLRU.Len() > 0 {
		back := pool.idleLRU.Back()
		if victim, ok := back.Value.(*pooledConn); ok {
			pool.removeIdleLocked(victim)
			backendCount := pool.countsFor(victim.backend)
			evicted = append(evicted, evictedConn{
				pc:      victim,
				reason:  "lru",
				backend: victim.backend,
				active:  backendCount.active,
				idle:    backendCount.idle,
			})
		}
	}

	// 3. Reserve a slot and dial if under global MaxTotalConns.
	if pool.activeConns+pool.idleLRU.Len() < pool.cfg.MaxTotalConns {
		pool.activeConns++
		bc := pool.countsFor(backend)
		bc.active++
		return nil, evicted, true, nil, nil
	}

	return nil, evicted, false, pool.notify, nil
}

func (pool *Pool) dialReserved(
	ctx context.Context,
	key poolKey,
	backend string,
	rawSources []string,
) (*pooledConn, error) {

	opts := []ClientOption{
		WithDialTimeout(pool.cfg.DialTimeout),
		WithIOTimeout(pool.cfg.IOTimeout),
		WithPipelineWindow(pool.cfg.PipelineWindow),
		WithMaxPayloadBytes(pool.cfg.MaxPayloadBytes),
		WithLocalAddr(pool.cfg.LocalAddr),
	}

	if len(rawSources) > 0 {
		opts = append(opts, WithSources(rawSources...))
	}

	if pool.cfg.DisableIdentify {
		opts = append(opts, WithIdentify(""))
	} else {
		opts = append(opts, WithIdentify(pool.cfg.Identify))
	}

	client, err := Dial(ctx, key.addr, opts...)
	if err != nil {
		pool.mu.Lock()
		pool.activeConns--
		bc := pool.countsFor(backend)
		bc.active--
		active, idle := bc.active, bc.idle
		pool.signalWaitersLocked()
		pool.mu.Unlock()

		if pool.cfg.OnConnectionsChange != nil {
			pool.cfg.OnConnectionsChange(backend, active, idle)
		}

		return nil, err
	}

	pool.mu.Lock()
	bc := pool.countsFor(backend)
	active, idle := bc.active, bc.idle
	pool.mu.Unlock()

	if pool.cfg.OnConnectionsChange != nil {
		pool.cfg.OnConnectionsChange(backend, active, idle)
	}

	return &pooledConn{
		key:      key,
		backend:  backend,
		client:   client,
		lastUsed: time.Now(),
	}, nil
}

func (pool *Pool) release(pooled *pooledConn) {

	now := time.Now()
	pool.mu.Lock()
	pool.activeConns--
	counts := pool.countsFor(pooled.backend)
	counts.active--

	const evictReasonClosed = "closed"

	var evictReason string
	switch {
	case pool.closed:
		evictReason = evictReasonClosed

	case pool.isLifetimeExpiredLocked(pooled, now):
		evictReason = "ttl"

	case len(pool.buckets[pooled.key]) >= pool.cfg.MaxIdlePerKey:
		evictReason = "max_idle"
	}

	if evictReason != "" {
		active, idle := counts.active, counts.idle
		pool.signalWaitersLocked()
		pool.mu.Unlock()

		closeQuietly(pooled.client)
		if pool.cfg.OnEvict != nil && evictReason != evictReasonClosed {
			pool.cfg.OnEvict(pooled.backend, evictReason)
		}

		if pool.cfg.OnConnectionsChange != nil {
			pool.cfg.OnConnectionsChange(pooled.backend, active, idle)
		}

		return
	}

	pooled.lastUsed = now
	pooled.lruElem = pool.idleLRU.PushFront(pooled)
	pool.buckets[pooled.key] = append(pool.buckets[pooled.key], pooled)
	counts.idle++
	active, idle := counts.active, counts.idle
	pool.signalWaitersLocked()
	pool.mu.Unlock()

	if pool.cfg.OnConnectionsChange != nil {
		pool.cfg.OnConnectionsChange(pooled.backend, active, idle)
	}
}

func (pool *Pool) discard(pooled *pooledConn, reason string) {

	pool.mu.Lock()
	pool.activeConns--
	bc := pool.countsFor(pooled.backend)
	bc.active--
	active, idle := bc.active, bc.idle
	pool.signalWaitersLocked()
	pool.mu.Unlock()

	closeQuietly(pooled.client)
	if pool.cfg.OnEvict != nil {
		pool.cfg.OnEvict(pooled.backend, reason)
	}

	if pool.cfg.OnConnectionsChange != nil {
		pool.cfg.OnConnectionsChange(pooled.backend, active, idle)
	}
}

func (pool *Pool) removeIdleLocked(pooled *pooledConn) {

	pool.idleLRU.Remove(pooled.lruElem)
	pooled.lruElem = nil

	slice := pool.buckets[pooled.key]
	for i, item := range slice {
		if item == pooled {
			slice[i] = slice[len(slice)-1]
			slice[len(slice)-1] = nil
			slice = slice[:len(slice)-1]
			break
		}
	}

	if len(slice) == 0 {
		delete(pool.buckets, pooled.key)
	} else {
		pool.buckets[pooled.key] = slice
	}

	pool.countsFor(pooled.backend).idle--
}

func (pool *Pool) closeEvicted(evicted []evictedConn) {

	for _, evVal := range evicted {
		if evVal.pc != nil {
			closeQuietly(evVal.pc.client)
			if pool.cfg.OnEvict != nil {
				pool.cfg.OnEvict(evVal.backend, evVal.reason)
			}
		}

		if pool.cfg.OnConnectionsChange != nil {
			pool.cfg.OnConnectionsChange(evVal.backend, evVal.active, evVal.idle)
		}
	}
}

func (pool *Pool) isExpiredLocked(pooled *pooledConn, now time.Time) bool {

	if pool.isLifetimeExpiredLocked(pooled, now) {
		return true
	}

	return pool.cfg.MaxIdleTime > 0 && now.Sub(pooled.lastUsed) >= pool.cfg.MaxIdleTime
}

func (pool *Pool) isLifetimeExpiredLocked(pc *pooledConn, now time.Time) bool {
	return pool.cfg.MaxConnLifetime > 0 && now.Sub(pc.client.CreatedAt()) >= pool.cfg.MaxConnLifetime
}

func (pool *Pool) countsFor(backend string) *backendCounts {

	counts, ok := pool.counts[backend]
	if !ok {
		counts = &backendCounts{}
		pool.counts[backend] = counts
	}

	return counts
}

func (pool *Pool) signalWaitersLocked() {
	close(pool.notify)
	pool.notify = make(chan struct{})
}

func isRetryableStaleConnErr(err error) bool {

	return err != nil &&
		!errors.Is(err, io.ErrUnexpectedEOF) &&
		!errors.Is(err, context.Canceled) &&
		!errors.Is(err, context.DeadlineExceeded) &&
		!errors.Is(err, ErrInvalidSource) &&
		!errors.Is(err, ErrInvalidCommand) &&
		!errors.Is(err, ErrExcludeUnsupported) &&
		!errors.Is(err, ErrPayloadTooLarge) &&
		!errors.Is(err, ErrMalformedReply)
}
