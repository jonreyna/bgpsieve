package httpapi

import (
	"sync"
)

type batchTotals struct {
	mu       sync.Mutex
	v4       int
	v6       int
	asns     int
	queries  int
	anyHit   bool
	anyStale bool
	anyMiss  bool
}

func (totals *batchTotals) add(out *BatchItemResult) {

	if out.Result == nil {
		return
	}

	totals.mu.Lock()
	defer totals.mu.Unlock()
	totals.v4 += out.Result.Stats.IPv4Prefixes
	totals.v6 += out.Result.Stats.IPv6Prefixes
	totals.asns += out.Result.Stats.ASNs
	totals.queries += out.Result.Stats.IRRdQueries
	switch out.CacheStatus {
	case string(CacheStatusHit):
		totals.anyHit = true

	case string(CacheStatusStale):
		totals.anyStale = true

	default:
		totals.anyMiss = true
	}
}
