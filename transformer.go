package bgpsieve

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expand"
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

// TransformerChain composes an outer-to-inner chain of [TransformerMiddleware]
// decorators into a single middleware.
func TransformerChain(outer TransformerMiddleware, others ...TransformerMiddleware) TransformerMiddleware {

	return func(next Transformer) Transformer {

		for _, mw := range slices.Backward(others) {
			next = mw(next)
		}

		return outer(next)
	}
}

// DefaultTransformer returns the standard stateless [TransformerFunc].
// It deep-clones raw's trees and ASN set before mutating them so cached
// [RawResult] instances remain concurrency-safe and immutable.
func DefaultTransformer() TransformerFunc {
	return TransformerFunc(defaultTransform)
}

func defaultTransform(ctx context.Context, raw *RawResult, opts *TransformOptions) (*Result, error) {

	if raw == nil {
		return nil, ErrNilRawResult
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var options TransformOptions
	if opts != nil {
		options = *opts
	}

	if err := validateTransformOptions(raw.V4, raw.V6, &options); err != nil {
		return nil, err
	}

	if options.RPKIDropInvalid && raw.Origins == nil {
		return nil, fmt.Errorf("%w: RPKI pruning validates each prefix against its origin ASNs", ErrMissingOrigins)
	}

	ipv4 := raw.V4.Clone()
	ipv6 := raw.V6.Clone()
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

	if options.StripBogons {
		stats.BogonsStripped = stripTreeBogons(ipv4, origins) + stripTreeBogons(ipv6, origins)
	}

	if options.RPKIDropInvalid && options.RPKITable != nil {
		stats.UnknownOriginPolicy = options.UnknownOriginPolicy.effective()

		pruneTreeRPKI(ipv4, origins, options.RPKITable, options.UnknownOriginPolicy, &stats)
		pruneTreeRPKI(ipv6, origins, options.RPKITable, options.UnknownOriginPolicy, &stats)
	}

	// Count retained routes before refinement or aggregation can collapse covered
	// descendants into glue nodes, excluding routes shorter than RefineLow.
	retainedRoutes := countRetainedRoutes(ipv4, options.RefineLow) + countRetainedRoutes(ipv6, options.RefineLow)

	refineLimit := refinementCeiling(&options, origins)
	applyRefine(ipv4, ipv4MaxPrefixBits, options.RefineLow, options.RefineHigh, refineLimit)
	applyRefine(ipv6, ipv6MaxPrefixBits, options.RefineLow, options.RefineHigh, refineLimit)

	stats.BeforeAggregateV4 = countActiveEntries(ipv4)
	stats.BeforeAggregateV6 = countActiveEntries(ipv6)

	applyAggregation(ipv4, ipv6, options.Aggregate, options.HyperAggregate)

	stats.IPv4Prefixes = countActiveEntries(ipv4)
	stats.IPv6Prefixes = countActiveEntries(ipv6)
	totalEntries := stats.IPv4Prefixes + stats.IPv6Prefixes

	if options.MaxPrefixes > 0 && totalEntries > options.MaxPrefixes {
		return nil, fmt.Errorf("%w: %d prefixes exceeds limit %d", ErrPrefixLimitExceeded, totalEntries, options.MaxPrefixes)
	}

	// Derive session maximum-prefix guidance from retained routes prior to
	// refinement or aggregation compression (with a floor of emitted entries)
	// so collapsed prefix ranges never under-size limits.
	stats.SuggestedMaxPrefix = computeSuggestedMaxPrefix(max(retainedRoutes, totalEntries))
	if asns != nil {
		stats.ASNs = asns.Len()
	}

	return &Result{
		V4:      ipv4,
		V6:      ipv6,
		ASNs:    asns,
		Origins: origins,
		Stats:   stats,
	}, nil
}

func applyAggregation(ipv4, ipv6 *radix.Tree, aggregate, hyper bool) {

	if aggregate || hyper {
		if ipv4 != nil {
			ipv4.Aggregate()
		}

		if ipv6 != nil {
			ipv6.Aggregate()
		}
	}

	if hyper {
		if ipv4 != nil {
			ipv4.HyperAggregate()
		}

		if ipv6 != nil {
			ipv6.HyperAggregate()
		}
	}
}

func validateTransformOptions(ipv4, ipv6 *radix.Tree, options *TransformOptions) error {

	if options.MaxPrefixes < 0 {
		return &ErrorValidation{Field: fieldMaxPrefixes, Reason: reasonNonNegative}
	}

	if !options.UnknownOriginPolicy.IsValid() {
		return &ErrorValidation{
			Field:  "unknown_origin_policy",
			Reason: fmt.Sprintf("unknown policy %q", options.UnknownOriginPolicy),
		}
	}

	if options.RPKIDropInvalid {
		if err := validatePruning(
			options.RPKITable, options.HyperAggregate, options.RefineLow > 0 || options.RefineHigh > 0,
		); err != nil {
			return err
		}
	}

	if options.RefineLow == 0 && options.RefineHigh == 0 {
		return nil
	}

	if ipv4 != nil {
		if err := validateRefineBoundsForAF("ipv4", ipv4MaxPrefixBits, options.RefineLow, options.RefineHigh); err != nil {
			return err
		}
	}

	if ipv6 != nil {
		if err := validateRefineBoundsForAF("ipv6", ipv6MaxPrefixBits, options.RefineLow, options.RefineHigh); err != nil {
			return err
		}
	}

	if ipv4 == nil && ipv6 == nil && options.RefineHigh > 0 && options.RefineLow > options.RefineHigh {
		return &ErrorValidation{
			Field:  fieldRefineLow,
			Reason: fmt.Sprintf("refine_low (%d) cannot exceed refine_high (%d)", options.RefineLow, options.RefineHigh),
		}
	}

	return nil
}

func validateRefineBoundsForAF(family string, maxBits, refineLow, refineHigh uint8) error {

	high := refineHigh
	if high == 0 {
		high = maxBits
	}

	if refineLow > maxBits || high > maxBits {
		return &ErrorValidation{
			Field:  fieldRefine,
			Reason: fmt.Sprintf("refine bounds %d..%d exceed maximum %d for %s", refineLow, high, maxBits, family),
		}
	}

	if refineLow > high {
		return &ErrorValidation{
			Field:  fieldRefineLow,
			Reason: fmt.Sprintf("refine_low (%d) cannot exceed refine_high (%d)", refineLow, high),
		}
	}

	return nil
}

func stripTreeBogons(tree *radix.Tree, origins *expand.OriginIndex) int {

	if tree == nil {
		return 0
	}

	removed := tree.StripBogons()
	if removed > 0 && origins != nil {
		for p := range origins.All() {
			if p.Addr().Is6() == tree.IsIPv6() && radix.IsBogon(p) {
				origins.Delete(p)
			}
		}
	}

	return removed
}

func pruneTreeRPKI(
	tree *radix.Tree,
	origins *expand.OriginIndex,
	table *rpki.Table,
	unknownPolicy UnknownOriginPolicy,
	stats *ExpansionStats,
) {

	if tree == nil || table == nil {
		return
	}

	var toDelete []netip.Prefix
	for e := range tree.Entries() {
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

	for _, prefix := range toDelete {
		if tree.Delete(prefix) {
			stats.RPKIDroppedInvalid++
		}

		if origins != nil {
			origins.Delete(prefix)
		}
	}
}

func evaluatePrefixForPruning(
	prefix netip.Prefix,
	origins *expand.OriginIndex,
	table *rpki.Table,
	unknownPolicy UnknownOriginPolicy,
) (bool, bool) {

	info, found := origins.Lookup(prefix)
	if !found || len(info.ASNs) == 0 {
		if unknownPolicy == UnknownOriginDrop {
			return false, false
		}

		return true, false
	}

	var surviving []asn.ASN
	hasValid := false
	hasNotFound := false
	for _, origin := range info.ASNs {
		switch table.Validate(prefix, uint32(origin)) {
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
			origins.Delete(prefix)
			origins.MarkUnknown(prefix, expand.OriginSourceStatic)
			return true, false
		}

		return false, false
	}

	if len(surviving) < len(info.ASNs) {
		origins.Delete(prefix)
		for _, a := range surviving {
			origins.AddOrigin(prefix, a, "")
		}

		if info.Unknown && unknownPolicy != UnknownOriginDrop {
			origins.MarkUnknown(prefix, "")
		}

		for _, src := range info.Sources {
			origins.AddOrigin(prefix, surviving[0], src)
		}
	}

	_ = hasNotFound
	return true, hasValid
}

// rpkiRefineLimit caps how far refinement may extend each entry once RPKI
// pruning is on, so -R and -r never admit a more-specific that validation
// would drop. An entry with an unknown origin is capped as if no origin
// matched, since none can be validated.
func rpkiRefineLimit(origins *expand.OriginIndex, table *rpki.Table) func(netip.Prefix) uint8 {

	return func(prefix netip.Prefix) uint8 {

		info, found := origins.Lookup(prefix)
		if !found || info.Unknown {
			return table.MaxSafeLength(prefix, nil)
		}

		asns := make([]uint32, len(info.ASNs))
		for i, a := range info.ASNs {
			asns[i] = uint32(a)
		}

		return table.MaxSafeLength(prefix, asns)
	}
}

func applyRefine(tree *radix.Tree, defaultMax, refineLow, refineHigh uint8, limit func(netip.Prefix) uint8) {

	if tree == nil || (refineLow == 0 && refineHigh == 0) {
		return
	}

	hi := refineHigh
	if hi == 0 {
		hi = defaultMax
	}

	tree.RefineCapped(hi, limit)
	if refineLow > 0 {
		tree.RefineLowCapped(refineLow, limit)
	}
}

func countRetainedRoutes(tree *radix.Tree, refineLow uint8) int {

	if tree == nil {
		return 0
	}

	count := 0
	for e := range tree.Entries() {
		if refineLow > 0 && uint8(e.Prefix.Bits()) < refineLow { //nolint:gosec // Masked prefix Bits is 0..128.
			continue
		}

		count++
	}

	return count
}

func countActiveEntries(tree *radix.Tree) int {

	if tree == nil {
		return 0
	}

	n := 0
	for range tree.Entries() {
		n++
	}

	return n
}

// Hyper-aggregation discards length constraints and can introduce invalid parents.
func validatePruning(table *rpki.Table, hyper, refine bool) error {

	if hyper {
		return &ErrorValidation{
			Field:  fieldHyperAggregate,
			Reason: "hyper-aggregation is incompatible with RPKI pruning, use ordinary aggregation (-A)",
		}
	}

	if table == nil {
		return &ErrorValidation{Field: fieldRPKIDropInvalid, Reason: "RPKI pruning requires a loaded VRP table"}
	}

	if refine && table.Metadata().CoveringOnly {
		return &ErrorValidation{Field: fieldRefine, Reason: "refinement requires a full validator export (--rpki-vrps)"}
	}

	return nil
}

func refinementCeiling(options *TransformOptions, origins *expand.OriginIndex) func(netip.Prefix) uint8 {

	var refineLimit func(netip.Prefix) uint8
	if options.RPKIDropInvalid && options.RPKITable != nil {
		refineLimit = rpkiRefineLimit(origins, options.RPKITable)
	}

	// The low pass sees no aggregate on a prefix exactly as long as -R.
	// Supply the ceiling again so it cannot fall back to the family maximum.
	legacy := options.Compat == CompatBgpq3 || options.Compat == CompatBgpq4
	if options.RefineHigh != 0 && options.RefineLow != 0 && (!legacy || options.RPKIDropInvalid) {
		validator := refineLimit
		refineLimit = func(prefix netip.Prefix) uint8 {

			if validator == nil {
				return options.RefineHigh
			}

			return min(options.RefineHigh, validator(prefix))
		}
	}

	return refineLimit
}
