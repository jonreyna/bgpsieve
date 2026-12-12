package expand

import (
	"time"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/radix"
)

// RawResult holds the untransformed IRR expansion output produced by
// [Engine.Expand]. Callers caching raw expansions (such as an HTTP service)
// should treat V4, V6, and ASNs as immutable and clone them before applying
// refinement or aggregation transforms.
type RawResult struct {
	// V4 contains all expanded IPv4 prefixes, or nil if IPv4 was not requested.
	V4 *radix.Tree
	// V6 contains all expanded IPv6 prefixes, or nil if IPv6 was not requested.
	V6 *radix.Tree
	// ASNs contains all expanded 32-bit Autonomous System Numbers.
	ASNs *asn.Set
	// Origins maps each expanded prefix to its originating ASNs and provenance
	// sources. Callers must clone Origins before mutating it.
	Origins *OriginIndex
	// IRRdQueries is the total number of individual IRRd wire commands issued.
	IRRdQueries int
	// IRRdDuration is the cumulative wall-clock time spent waiting on [irrd.Querier].
	IRRdDuration time.Duration
	// BFSWaves is the number of client-side BFS expansion waves executed when
	// MaxDepth or Stoplist required client-side traversal.
	BFSWaves int
	// StoplistSkipped is the number of AS-SETs or ASNs skipped due to [Query.Stoplist].
	StoplistSkipped int
	// PrunedASNs is the number of ASNs removed by [Query.ValidateASNs].
	PrunedASNs int
	// SourcePins is the number of source-pinned ("SOURCE::OBJECT") root inputs processed.
	SourcePins int
	// MissingObjects lists missing sets and, with TrackRoots on multi-object
	// queries, inputs that supplied no usable result in any selected family.
	MissingObjects []string
}
