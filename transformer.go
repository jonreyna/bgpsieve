package bgpsieve

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/radix"
	"github.com/jonreyna/bgpsieve/rpki"
)

// Transformer clones an immutable [RawResult] and applies post-expansion prefix
// transforms (bogon stripping, refinement, aggregation, hyperaggregation, and
// router TCAM prefix limits).
type Transformer interface {
	// Transform returns a new [Result] with transforms from opts applied.
	Transform(ctx context.Context, raw *RawResult, opts *TransformOptions) (*Result, error)
}

// TransformerChain composes an outer-to-inner chain of [MiddlewareTransformer]
// decorators into a single middleware.
func TransformerChain(outer MiddlewareTransformer, others ...MiddlewareTransformer) MiddlewareTransformer {

	return func(next Transformer) Transformer {
		for _, mw := range slices.Backward(others) {
			next = mw(next)
		}

		return outer(next)
	}
}

// DefaultTransformer returns the standard stateless [Transformer].
// It deep-clones raw's trees and ASN set before mutating them so cached
// [RawResult] instances remain concurrency-safe and immutable.
func DefaultTransformer() Transformer {
	return TransformerFunc(defaultTransform)
}

func defaultTransform(ctx context.Context, raw *RawResult, opts *TransformOptions) (*Result, error) {

	if raw == nil {
		return nil, ErrNilRawResult
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var o TransformOptions
	if opts != nil {
		o = *opts
	}

	if err := validateTransformOptions(raw.V4, raw.V6, &o); err != nil {
		return nil, err
	}

	if o.RPKIDropInvalid && raw.Origins == nil {
		return nil, fmt.Errorf("%w: RPKI pruning validates each prefix against its origin ASNs", ErrMissingOrigins)
	}

	v4 := raw.V4.Clone()
	v6 := raw.V6.Clone()
	asns := raw.ASNs.Clone()
	origins := raw.Origins.Clone()

	stats := ExpansionStats{
		IRRdQueries:     raw.IRRdQueries,
		IRRdDuration:    raw.IRRdDuration,
		BFSWaves:        raw.BFSWaves,
		StoplistSkipped: raw.StoplistSkipped,
		PrunedASNs:      raw.PrunedASNs,
		SourcePins:      raw.SourcePins,
	}

	if o.StripBogons {
		stats.BogonsStripped = stripTreeBogons(v4, origins) + stripTreeBogons(v6, origins)
	}

	if o.RPKIDropInvalid && o.RPKITable != nil {
		pruneTreeRPKI(v4, origins, o.RPKITable, o.UnknownOriginPolicy, &stats)
		pruneTreeRPKI(v6, origins, o.RPKITable, o.UnknownOriginPolicy, &stats)
	}

	// Count retained routes before refinement or aggregation can collapse covered
	// descendants into glue nodes, excluding routes shorter than RefineLow.
	retainedRoutes := countRetainedRoutes(v4, o.RefineLow) + countRetainedRoutes(v6, o.RefineLow)

	var refineLimit func(netip.Prefix) uint8
	if o.RPKIDropInvalid && o.RPKITable != nil {
		refineLimit = rpkiRefineLimit(origins, o.RPKITable)
	}

	applyRefine(v4, 32, o.RefineLow, o.RefineHigh, refineLimit)
	applyRefine(v6, 128, o.RefineLow, o.RefineHigh, refineLimit)

	stats.BeforeAggregateV4 = countActiveEntries(v4)
	stats.BeforeAggregateV6 = countActiveEntries(v6)

	applyAggregation(v4, v6, o.Aggregate, o.HyperAggregate)

	stats.IPv4Prefixes = countActiveEntries(v4)
	stats.IPv6Prefixes = countActiveEntries(v6)
	totalEntries := stats.IPv4Prefixes + stats.IPv6Prefixes

	if o.MaxPrefixes > 0 && totalEntries > o.MaxPrefixes {
		return nil, fmt.Errorf("%w: %d prefixes exceeds limit %d", ErrPrefixLimitExceeded, totalEntries, o.MaxPrefixes)
	}

	// Derive session maximum-prefix guidance from retained routes prior to
	// refinement or aggregation compression (with a floor of emitted entries)
	// so collapsed prefix ranges never under-size limits.
	stats.SuggestedMaxPrefix = computeSuggestedMaxPrefix(max(retainedRoutes, totalEntries))
	if asns != nil {
		stats.ASNs = asns.Len()
	}

	return &Result{
		V4:      v4,
		V6:      v6,
		ASNs:    asns,
		Origins: origins,
		Stats:   stats,
	}, nil
}

func applyAggregation(v4, v6 *radix.Tree, aggregate, hyper bool) {

	if aggregate || hyper {
		if v4 != nil {
			v4.Aggregate()
		}

		if v6 != nil {
			v6.Aggregate()
		}
	}

	if hyper {
		if v4 != nil {
			v4.HyperAggregate()
		}

		if v6 != nil {
			v6.HyperAggregate()
		}
	}
}

func validateTransformOptions(v4, v6 *radix.Tree, o *TransformOptions) error {

	if o.MaxPrefixes < 0 {
		return &ValidationError{Field: "max_prefixes", Reason: "must be >= 0"}
	}

	if !o.UnknownOriginPolicy.IsValid() {
		return &ValidationError{Field: "unknown_origin_policy", Reason: fmt.Sprintf("unknown policy %q", o.UnknownOriginPolicy)}
	}

	if o.RPKIDropInvalid && o.RPKITable == nil {
		return &ValidationError{Field: "rpki_drop_invalid", Reason: "RPKI pruning requires a loaded VRP table"}
	}

	if o.RefineLow == 0 && o.RefineHigh == 0 {
		return nil
	}

	if v4 != nil {
		if err := validateRefineBoundsForAF("ipv4", 32, o.RefineLow, o.RefineHigh); err != nil {
			return err
		}
	}

	if v6 != nil {
		if err := validateRefineBoundsForAF("ipv6", 128, o.RefineLow, o.RefineHigh); err != nil {
			return err
		}
	}

	if v4 == nil && v6 == nil && o.RefineHigh > 0 && o.RefineLow > o.RefineHigh {
		return &ValidationError{
			Field:  "refine_low",
			Reason: fmt.Sprintf("refine_low (%d) cannot exceed refine_high (%d)", o.RefineLow, o.RefineHigh),
		}
	}

	return nil
}

func validateRefineBoundsForAF(af string, maxBits, refineLow, refineHigh uint8) error {

	hi := refineHigh
	if hi == 0 {
		hi = maxBits
	}

	if refineLow > maxBits || hi > maxBits {
		return &ValidationError{
			Field:  "refine",
			Reason: fmt.Sprintf("refine bounds %d..%d exceed maximum %d for %s", refineLow, hi, maxBits, af),
		}
	}

	if refineLow > hi {
		return &ValidationError{
			Field:  "refine_low",
			Reason: fmt.Sprintf("refine_low (%d) cannot exceed refine_high (%d)", refineLow, hi),
		}
	}

	return nil
}

func stripTreeBogons(t *radix.Tree, origins *expander.OriginIndex) int {

	if t == nil {
		return 0
	}

	removed := t.StripBogons()
	if removed > 0 && origins != nil {
		for p := range origins.All() {
			if p.Addr().Is6() == t.IsIPv6() && radix.IsBogon(p) {
				origins.Delete(p)
			}
		}
	}

	return removed
}

func pruneTreeRPKI(t *radix.Tree, origins *expander.OriginIndex, table *rpki.Table, unknownPolicy UnknownOriginPolicy, stats *ExpansionStats) {

	if t == nil || table == nil {
		return
	}

	var toDelete []netip.Prefix
	for e := range t.Entries() {
		keep, valid := evaluatePrefixForPruning(e.Prefix, origins, table, unknownPolicy)
		if !keep {
			toDelete = append(toDelete, e.Prefix)
			continue
		}

		if valid {
			stats.RPKIValid++
		} else {
			stats.RPKINotFound++
		}
	}

	for _, p := range toDelete {
		if t.Delete(p) {
			stats.RPKIDroppedInvalid++
		}

		if origins != nil {
			origins.Delete(p)
		}
	}
}

func evaluatePrefixForPruning(p netip.Prefix, origins *expander.OriginIndex, table *rpki.Table, unknownPolicy UnknownOriginPolicy) (keep, hasValid bool) {

	info, found := origins.Lookup(p)
	if !found || len(info.ASNs) == 0 {
		if unknownPolicy == UnknownOriginDrop {
			return false, false
		}

		return true, false
	}

	var surviving []asn.ASN
	hasNotFound := false
	for _, origin := range info.ASNs {
		switch table.Validate(p, uint32(origin)) {
		case rpki.Valid:
			hasValid = true
			surviving = append(surviving, origin)

		case rpki.NotFound:
			hasNotFound = true
			surviving = append(surviving, origin)

		case rpki.Invalid:
			// Drop this (prefix, origin) pair.
		}
	}

	if len(surviving) == 0 {
		if info.Unknown && unknownPolicy != UnknownOriginDrop {
			origins.Delete(p)
			origins.MarkUnknown(p, expander.OriginSourceStatic)
			return true, false
		}

		return false, false
	}

	if len(surviving) < len(info.ASNs) {
		origins.Delete(p)
		for _, a := range surviving {
			origins.AddOrigin(p, a, "")
		}

		if info.Unknown && unknownPolicy != UnknownOriginDrop {
			origins.MarkUnknown(p, "")
		}

		for _, src := range info.Sources {
			origins.AddOrigin(p, surviving[0], src)
		}
	}

	_ = hasNotFound
	return true, hasValid
}

// rpkiRefineLimit caps how far refinement may extend each entry once RPKI
// pruning is on, so -R and -r never admit a more-specific that validation
// would drop. An entry with an unknown origin is capped as if no origin
// matched, since none can be validated.
func rpkiRefineLimit(origins *expander.OriginIndex, table *rpki.Table) func(netip.Prefix) uint8 {

	return func(p netip.Prefix) uint8 {

		info, found := origins.Lookup(p)
		if !found || info.Unknown {
			return table.MaxSafeLength(p, nil)
		}

		asns := make([]uint32, len(info.ASNs))
		for i, a := range info.ASNs {
			asns[i] = uint32(a)
		}

		return table.MaxSafeLength(p, asns)
	}
}

func applyRefine(t *radix.Tree, defaultMax, refineLow, refineHigh uint8, limit func(netip.Prefix) uint8) {

	if t == nil || (refineLow == 0 && refineHigh == 0) {
		return
	}

	hi := refineHigh
	if hi == 0 {
		hi = defaultMax
	}

	t.RefineCapped(hi, limit)
	if refineLow > 0 {
		t.RefineLowCapped(refineLow, limit)
	}
}

func countRetainedRoutes(t *radix.Tree, refineLow uint8) int {

	if t == nil {
		return 0
	}

	n := 0
	for e := range t.Entries() {
		if refineLow > 0 && uint8(e.Prefix.Bits()) < refineLow { //nolint:gosec // Masked prefix Bits is 0..128.
			continue
		}

		n++
	}

	return n
}

func countActiveEntries(t *radix.Tree) int {

	if t == nil {
		return 0
	}

	n := 0
	for range t.Entries() {
		n++
	}

	return n
}
