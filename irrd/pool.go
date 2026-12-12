package irrd

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

const reasonTTL = "ttl"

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

	metricsMu   sync.Mutex
	stop        chan struct{}
	stopped     chan struct{}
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

	pool := &Pool{stop: make(chan struct{}), stopped: make(chan struct{}),
		cfg:     cfg.withDefaults(),
		buckets: make(map[poolKey][]*pooledConn),
		idleLRU: list.New(),
		counts:  make(map[string]*backendCounts),
		notify:  make(chan struct{}),
	}
	go pool.reapIdle()
	return pool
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

		if errors.Is(queryErr, ErrExcludeUnsupported) && !pooled.client.Broken() {
			pool.release(pooled)
			return nil, queryErr
		}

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
	close(pool.stop)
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

	<-pool.stopped
	var firstErr error
	for _, pc := range toClose {
		pool.publishCounts(pc.backend)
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
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}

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
			reason := reasonTTL
			if cand.client.Broken() {
				reason = "broken"
			}

			evicted = append(evicted, evictedConn{
				pc:      cand,
				reason:  reason,
				backend: cand.backend,
			})

			continue
		}

		pool.activeConns++
		counts.active++
		if pool.cfg.OnConnectionsChange != nil {
			evicted = append(evicted, evictedConn{
				backend: cand.backend,
			})
		}

		return cand, evicted, false, nil, nil
	}

	// 2. If global pool capacity is full, evict the least-recently-used idle conn.
	if pool.activeConns+pool.idleLRU.Len() >= pool.cfg.MaxTotalConns && pool.idleLRU.Len() > 0 {
		back := pool.idleLRU.Back()
		if victim, ok := back.Value.(*pooledConn); ok {
			pool.removeIdleLocked(victim)

			evicted = append(evicted, evictedConn{
				pc:      victim,
				reason:  "lru",
				backend: victim.backend,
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

		pool.signalWaitersLocked()
		pool.mu.Unlock()

		pool.publishCounts(backend)

		return nil, err
	}

	pool.publishCounts(backend)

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
		evictReason = reasonTTL

	case len(pool.buckets[pooled.key]) >= pool.cfg.MaxIdlePerKey:
		evictReason = "max_idle"
	}

	if evictReason != "" {

		pool.signalWaitersLocked()
		pool.mu.Unlock()

		closeQuietly(pooled.client)
		if pool.cfg.OnEvict != nil && evictReason != evictReasonClosed {
			pool.cfg.OnEvict(pooled.backend, evictReason)
		}

		pool.publishCounts(pooled.backend)

		return
	}

	pooled.lastUsed = now
	pooled.lruElem = pool.idleLRU.PushFront(pooled)
	pool.buckets[pooled.key] = append(pool.buckets[pooled.key], pooled)
	counts.idle++

	pool.signalWaitersLocked()
	pool.mu.Unlock()

	pool.publishCounts(pooled.backend)
}

func (pool *Pool) discard(pooled *pooledConn, reason string) {

	pool.mu.Lock()
	pool.activeConns--
	bc := pool.countsFor(pooled.backend)
	bc.active--

	pool.signalWaitersLocked()
	pool.mu.Unlock()

	closeQuietly(pooled.client)
	if pool.cfg.OnEvict != nil {
		pool.cfg.OnEvict(pooled.backend, reason)
	}

	pool.publishCounts(pooled.backend)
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

		pool.publishCounts(evVal.backend)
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

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}

	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, net.ErrClosed)
}

// Serialize callbacks and sample counts under the pool lock to avoid publishing
// an old observation after a newer update. Never run callbacks under pool.mu.
func (pool *Pool) publishCounts(backend string) {

	if pool.cfg.OnConnectionsChange == nil {
		return
	}

	pool.metricsMu.Lock()
	defer pool.metricsMu.Unlock()
	pool.mu.Lock()
	counts := *pool.countsFor(backend)
	pool.mu.Unlock()
	pool.cfg.OnConnectionsChange(backend, counts.active, counts.idle)
}

func (pool *Pool) reapIdle() {

	defer close(pool.stopped)
	ticker := time.NewTicker(pool.cfg.MaxIdleTime)
	defer ticker.Stop()
	for {
		select {
		case <-pool.stop:
			return
		case now := <-ticker.C:
			pool.expireIdle(now)
		}
	}
}

func (pool *Pool) expireIdle(now time.Time) {

	pool.mu.Lock()
	var expired []evictedConn
	for elem := pool.idleLRU.Back(); elem != nil; {
		previous := elem.Prev()
		if item, ok := elem.Value.(*pooledConn); ok && pool.isExpiredLocked(item, now) {
			pool.removeIdleLocked(item)
			expired = append(expired, evictedConn{pc: item, backend: item.backend, reason: reasonTTL})
		}

		elem = previous
	}

	pool.mu.Unlock()
	pool.closeEvicted(expired)
}
