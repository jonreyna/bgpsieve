package bgpsieve

import "time"

// ExpansionStats summarizes prefix, ASN, transformation, and upstream IRRd
// telemetry for a completed policy generation.
type ExpansionStats struct {
	// IPv4Prefixes is the number of active IPv4 prefix entries after transforms.
	IPv4Prefixes int
	// IPv6Prefixes is the number of active IPv6 prefix entries after transforms.
	IPv6Prefixes int
	// BogonsStripped is the total number of bogon prefixes removed by StripBogons.
	BogonsStripped int
	// RPKIDroppedInvalid is the total number of prefixes removed because all of
	// their origins validated as RPKI Invalid (or were dropped by
	// [UnknownOriginDrop]).
	RPKIDroppedInvalid int
	// UnknownOriginPolicy reports the policy used for pruning, or empty when disabled.
	UnknownOriginPolicy UnknownOriginPolicy
	// RPKIValid is the count of retained prefixes with at least one RPKI Valid origin.
	RPKIValid int
	// RPKINotFound is the count of retained prefixes with no Valid origin and
	// at least one NotFound or retained origin-unknown state.
	RPKINotFound int
	// SuggestedMaxPrefix is a recommended BGP session maximum-prefix ceiling
	// derived from retained routes after bogon stripping and prior to refinement
	// or aggregation compression (excluding routes shorter than RefineLow, with
	// a floor of the emitted filter entry count), using ~20% headroom plus a
	// 5-prefix buffer.
	SuggestedMaxPrefix int
	// ASNs is the total number of ASNs in the final set.
	ASNs int
	// IRRdQueries is the total number of individual IRRd wire commands issued.
	IRRdQueries int
	// IRRdDuration is the cumulative wall-clock time spent waiting on IRRd.
	IRRdDuration time.Duration
	// BFSWaves is the number of client-side BFS expansion waves executed.
	BFSWaves int
	// StoplistSkipped is the number of AS-SETs or ASNs skipped due to Stoplist.
	StoplistSkipped int
	// PrunedASNs is the number of ASNs removed by ValidateASNs (-w).
	PrunedASNs int
	// SourcePins is the number of SOURCE::OBJECT pinned root objects processed.
	SourcePins int
	// BeforeAggregateV4 is the active IPv4 entry count prior to aggregation.
	BeforeAggregateV4 int
	// BeforeAggregateV6 is the active IPv6 entry count prior to aggregation.
	BeforeAggregateV6 int
}

const (
	suggestedMaxPrefixNumerator   = 12
	suggestedMaxPrefixDenominator = 10
	suggestedMaxPrefixBuffer      = 5
)

func computeSuggestedMaxPrefix(total int) int {

	if total <= 0 {
		return 0
	}

	return (total*suggestedMaxPrefixNumerator)/suggestedMaxPrefixDenominator + suggestedMaxPrefixBuffer
}
