package httpapi

import (
	"context"
	"testing"
)

// This shutdown sequence covers an existing fill and a late arrival.
func TestExpansionStop(t *testing.T) {

	t.Parallel()
	group := new(ExpansionGroup)
	ctx, cancel := context.WithCancel(t.Context())
	finish, ok := group.begin(cancel)
	if !ok {
		t.Fatal("rejected initial fill")
	}

	stopped := make(chan struct{})
	go func() { group.Stop(); close(stopped) }()
	<-ctx.Done()
	select {
	case <-stopped:
		t.Fatal("returned before work finished")
	default:
	}

	finish()
	<-stopped
	done, accepted := group.begin(cancel)
	defer done()
	if accepted {
		t.Fatal("accepted a late fill")
	}
}
