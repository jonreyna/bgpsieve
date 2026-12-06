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

type poolKey struct {
	addr    string
	sources string
}

type pooledConn struct {
	key      poolKey
	backend  string
	client   *Client
	lastUsed time.Time
	lruElem  *list.Element
}

type backendCounts struct {
	active int
	idle   int
}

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
func (p *Pool) QueryBatch(ctx context.Context, req *BatchRequest) ([]Response, error) {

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
		pc, reused, err := p.acquire(ctx, key, backend, req.Sources)
		if err != nil {
			return nil, err
		}

		responses, queryErr := pc.client.QueryBatch(ctx, &BatchRequest{
			Backend:     backend,
			Addr:        normAddr,
			ExcludeSets: req.ExcludeSets,
			Commands:    req.Commands,
			Sequential:  req.Sequential,
		})

		if queryErr != nil {
			p.discard(pc, "error")
			if attempt == 0 && reused && isRetryableStaleConnErr(queryErr) && ctx.Err() == nil {
				continue
			}

			return nil, queryErr
		}

		if pc.client.Broken() {
			p.discard(pc, "error")
			return responses, nil
		}

		p.release(pc)
		return responses, nil
	}

	return nil, context.Canceled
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

// Close closes every idle connection in p cleanly (sending !q\n) and prevents
// future checkouts. Active connections are closed when returned.
func (p *Pool) Close() error {

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}

	p.closed = true
	var toClose []*pooledConn
	for elem := p.idleLRU.Front(); elem != nil; elem = elem.Next() {
		if pc, ok := elem.Value.(*pooledConn); ok {
			toClose = append(toClose, pc)
			bc := p.countsFor(pc.backend)
			bc.idle--
		}
	}

	p.idleLRU.Init()
	clear(p.buckets)
	p.signalWaitersLocked()
	p.mu.Unlock()

	var firstErr error
	for _, pc := range toClose {
		if err := pc.client.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}

func (p *Pool) acquire(ctx context.Context, key poolKey, backend string, rawSources []string) (pc *pooledConn, reused bool, err error) {

	for {
		cand, evicted, needDial, waitCh, acqErr := p.tryAcquireLocked(key, backend)
		p.closeEvicted(evicted)

		if acqErr != nil {
			return nil, false, acqErr
		}

		if cand != nil {
			return cand, true, nil
		}

		if needDial {
			fresh, dialErr := p.dialReserved(ctx, key, backend, rawSources)
			return fresh, false, dialErr
		}

		select {
		case <-waitCh:

		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

type evictedConn struct {
	pc      *pooledConn
	reason  string
	backend string
	active  int
	idle    int
}

func (p *Pool) tryAcquireLocked(key poolKey, backend string) (pc *pooledConn, evicted []evictedConn, needDial bool, waitCh <-chan struct{}, err error) {

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil, nil, false, nil, ErrPoolClosed
	}

	now := time.Now()

	// 1. Try reusing an existing idle connection from the matching bucket.
	for listSlice := p.buckets[key]; len(listSlice) > 0; listSlice = p.buckets[key] {
		lastIdx := len(listSlice) - 1
		cand := listSlice[lastIdx]
		listSlice[lastIdx] = nil
		p.buckets[key] = listSlice[:lastIdx]
		if len(p.buckets[key]) == 0 {
			delete(p.buckets, key)
		}

		p.idleLRU.Remove(cand.lruElem)
		cand.lruElem = nil

		bc := p.countsFor(cand.backend)
		bc.idle--

		if p.isExpiredLocked(cand, now) || cand.client.Broken() {
			evicted = append(evicted, evictedConn{
				pc:      cand,
				reason:  "ttl",
				backend: cand.backend,
				active:  bc.active,
				idle:    bc.idle,
			})

			continue
		}

		p.activeConns++
		bc.active++
		if p.cfg.OnConnectionsChange != nil {
			evicted = append(evicted, evictedConn{
				backend: cand.backend,
				active:  bc.active,
				idle:    bc.idle,
			})
		}

		return cand, evicted, false, nil, nil
	}

	// 2. If global pool capacity is full, evict the least-recently-used idle conn.
	if p.activeConns+p.idleLRU.Len() >= p.cfg.MaxTotalConns && p.idleLRU.Len() > 0 {
		back := p.idleLRU.Back()
		if victim, ok := back.Value.(*pooledConn); ok {
			p.removeIdleLocked(victim)
			bc := p.countsFor(victim.backend)
			evicted = append(evicted, evictedConn{
				pc:      victim,
				reason:  "lru",
				backend: victim.backend,
				active:  bc.active,
				idle:    bc.idle,
			})
		}
	}

	// 3. Reserve a slot and dial if under global MaxTotalConns.
	if p.activeConns+p.idleLRU.Len() < p.cfg.MaxTotalConns {
		p.activeConns++
		bc := p.countsFor(backend)
		bc.active++
		return nil, evicted, true, nil, nil
	}

	return nil, evicted, false, p.notify, nil
}

func (p *Pool) dialReserved(ctx context.Context, key poolKey, backend string, rawSources []string) (*pooledConn, error) {

	opts := []ClientOption{
		WithDialTimeout(p.cfg.DialTimeout),
		WithIOTimeout(p.cfg.IOTimeout),
		WithPipelineWindow(p.cfg.PipelineWindow),
		WithMaxPayloadBytes(p.cfg.MaxPayloadBytes),
		WithLocalAddr(p.cfg.LocalAddr),
	}

	if len(rawSources) > 0 {
		opts = append(opts, WithSources(rawSources...))
	}

	if p.cfg.DisableIdentify {
		opts = append(opts, WithIdentify(""))
	} else {
		opts = append(opts, WithIdentify(p.cfg.Identify))
	}

	client, err := Dial(ctx, key.addr, opts...)
	if err != nil {
		p.mu.Lock()
		p.activeConns--
		bc := p.countsFor(backend)
		bc.active--
		active, idle := bc.active, bc.idle
		p.signalWaitersLocked()
		p.mu.Unlock()

		if p.cfg.OnConnectionsChange != nil {
			p.cfg.OnConnectionsChange(backend, active, idle)
		}

		return nil, err
	}

	p.mu.Lock()
	bc := p.countsFor(backend)
	active, idle := bc.active, bc.idle
	p.mu.Unlock()

	if p.cfg.OnConnectionsChange != nil {
		p.cfg.OnConnectionsChange(backend, active, idle)
	}

	return &pooledConn{
		key:      key,
		backend:  backend,
		client:   client,
		lastUsed: time.Now(),
	}, nil
}

func (p *Pool) release(pc *pooledConn) {

	now := time.Now()
	p.mu.Lock()
	p.activeConns--
	bc := p.countsFor(pc.backend)
	bc.active--

	var evictReason string
	switch {
	case p.closed:
		evictReason = "closed"

	case p.isLifetimeExpiredLocked(pc, now):
		evictReason = "ttl"

	case len(p.buckets[pc.key]) >= p.cfg.MaxIdlePerKey:
		evictReason = "max_idle"
	}

	if evictReason != "" {
		active, idle := bc.active, bc.idle
		p.signalWaitersLocked()
		p.mu.Unlock()

		closeQuietly(pc.client)
		if p.cfg.OnEvict != nil && evictReason != "closed" {
			p.cfg.OnEvict(pc.backend, evictReason)
		}

		if p.cfg.OnConnectionsChange != nil {
			p.cfg.OnConnectionsChange(pc.backend, active, idle)
		}

		return
	}

	pc.lastUsed = now
	pc.lruElem = p.idleLRU.PushFront(pc)
	p.buckets[pc.key] = append(p.buckets[pc.key], pc)
	bc.idle++
	active, idle := bc.active, bc.idle
	p.signalWaitersLocked()
	p.mu.Unlock()

	if p.cfg.OnConnectionsChange != nil {
		p.cfg.OnConnectionsChange(pc.backend, active, idle)
	}
}

func (p *Pool) discard(pc *pooledConn, reason string) {

	p.mu.Lock()
	p.activeConns--
	bc := p.countsFor(pc.backend)
	bc.active--
	active, idle := bc.active, bc.idle
	p.signalWaitersLocked()
	p.mu.Unlock()

	closeQuietly(pc.client)
	if p.cfg.OnEvict != nil {
		p.cfg.OnEvict(pc.backend, reason)
	}

	if p.cfg.OnConnectionsChange != nil {
		p.cfg.OnConnectionsChange(pc.backend, active, idle)
	}
}

func (p *Pool) removeIdleLocked(pc *pooledConn) {

	p.idleLRU.Remove(pc.lruElem)
	pc.lruElem = nil

	slice := p.buckets[pc.key]
	for i, item := range slice {
		if item == pc {
			slice[i] = slice[len(slice)-1]
			slice[len(slice)-1] = nil
			slice = slice[:len(slice)-1]
			break
		}
	}

	if len(slice) == 0 {
		delete(p.buckets, pc.key)
	} else {
		p.buckets[pc.key] = slice
	}

	p.countsFor(pc.backend).idle--
}

func (p *Pool) closeEvicted(evicted []evictedConn) {

	for _, ev := range evicted {
		if ev.pc != nil {
			closeQuietly(ev.pc.client)
			if p.cfg.OnEvict != nil {
				p.cfg.OnEvict(ev.backend, ev.reason)
			}
		}

		if p.cfg.OnConnectionsChange != nil {
			p.cfg.OnConnectionsChange(ev.backend, ev.active, ev.idle)
		}
	}
}

func (p *Pool) isExpiredLocked(pc *pooledConn, now time.Time) bool {

	if p.isLifetimeExpiredLocked(pc, now) {
		return true
	}

	return p.cfg.MaxIdleTime > 0 && now.Sub(pc.lastUsed) >= p.cfg.MaxIdleTime
}

func (p *Pool) isLifetimeExpiredLocked(pc *pooledConn, now time.Time) bool {
	return p.cfg.MaxConnLifetime > 0 && now.Sub(pc.client.CreatedAt()) >= p.cfg.MaxConnLifetime
}

func (p *Pool) countsFor(backend string) *backendCounts {

	bc, ok := p.counts[backend]
	if !ok {
		bc = &backendCounts{}
		p.counts[backend] = bc
	}

	return bc
}

func (p *Pool) signalWaitersLocked() {
	close(p.notify)
	p.notify = make(chan struct{})
}

// String returns a concise diagnostic summary of the pool state.
func (p *Pool) String() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return fmt.Sprintf("irrd.Pool(active=%d, idle=%d, buckets=%d)", p.activeConns, p.idleLRU.Len(), len(p.buckets))
}
