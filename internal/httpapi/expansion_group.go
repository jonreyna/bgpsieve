package httpapi

import (
	"context"
	"sync"
)

// ExpansionGroup owns detached cache fills for one server lifetime.
// The zero value accepts work until [ExpansionGroup.Stop] is called.
type ExpansionGroup struct {
	mu      sync.Mutex
	closed  bool
	active  map[*context.CancelFunc]struct{}
	workers sync.WaitGroup
}

// Stop prevents new work, cancels outstanding expansions and waits for their return.
func (group *ExpansionGroup) Stop() {

	group.mu.Lock()
	group.closed = true
	for cancel := range group.active {
		(*cancel)()
	}

	group.mu.Unlock()
	group.workers.Wait()
}

func (group *ExpansionGroup) begin(cancel context.CancelFunc) (func(), bool) {

	if group == nil {
		return cancel, true
	}

	group.mu.Lock()
	defer group.mu.Unlock()
	if group.closed {
		return cancel, false
	}

	if group.active == nil {
		group.active = make(map[*context.CancelFunc]struct{})
	}

	group.active[&cancel] = struct{}{}
	group.workers.Add(1)
	return func() {

		cancel()
		group.mu.Lock()
		delete(group.active, &cancel)
		group.mu.Unlock()
		group.workers.Done()
	}, true
}
