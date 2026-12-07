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

func (b *batchTotals) add(out *BatchItemResult) {

	if out.Result == nil {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.v4 += out.Result.Stats.IPv4Prefixes
	b.v6 += out.Result.Stats.IPv6Prefixes
	b.asns += out.Result.Stats.ASNs
	b.queries += out.Result.Stats.IRRdQueries
	switch out.CacheStatus {
	case "HIT":
		b.anyHit = true

	case "STALE":
		b.anyStale = true

	default:
		b.anyMiss = true
	}
}
