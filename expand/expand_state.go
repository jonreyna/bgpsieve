package expand

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/radix"
)

const maxBitmapBytes = 16 << 20

type expandState struct {
	engine         *Engine
	q              *Query
	includeV4      bool
	includeV6      bool
	suppliedPrefix bool

	res                   *RawResult
	expandedRangePrefixes int

	stop     map[string]struct{}
	stopASNs map[asn.ASN]struct{}

	asSets       []sourcedName
	routeSets    []sourcedName
	unpinnedASNs *asn.Set
	pinnedASNs   map[string]*asn.Set
	pinnedOrder  []string
}

func newExpandState(engine *Engine, query *Query) *expandState {

	includeV4 := query.IncludeV4
	includeV6 := query.IncludeV6
	if !includeV4 && !includeV6 {
		includeV4 = true
	}

	res := &RawResult{
		ASNs:    asn.NewSet(),
		Origins: NewOriginIndex(),
	}

	if includeV4 {
		res.V4 = radix.NewTree(false)
	}

	if includeV6 {
		res.V6 = radix.NewTree(true)
	}

	return &expandState{
		engine:       engine,
		q:            query,
		includeV4:    includeV4,
		includeV6:    includeV6,
		res:          res,
		unpinnedASNs: asn.NewSet(),
	}
}

func (state *expandState) initStoplist() error {

	if len(state.q.Stoplist) == 0 {
		return nil
	}

	state.stop = make(map[string]struct{}, len(state.q.Stoplist))
	state.stopASNs = make(map[asn.ASN]struct{})

	for _, raw := range state.q.Stoplist {
		if hasDisallowedChars(raw) {
			return fmt.Errorf("%w: invalid stoplist entry %q", ErrInvalidObject, raw)
		}

		state.stop[strings.ToUpper(raw)] = struct{}{}

		if hasPrefixFold(raw, "AS") && !strings.ContainsAny(raw, "-:") {
			if a, err := asn.Parse(raw); err == nil && a != 0 {
				state.stopASNs[a] = struct{}{}
				state.stop["AS"+a.FormatAsplain()] = struct{}{}
			}
		}
	}

	return nil
}

func (state *expandState) isStoppedName(obj sourcedName) bool {

	if len(state.stop) == 0 {
		return false
	}

	upper := strings.ToUpper(obj.name)
	if _, ok := state.stop[upper]; ok {
		return true
	}

	if obj.source != "" {
		_, ok := state.stop[obj.source+"::"+upper]
		return ok
	}

	return false
}

func (state *expandState) classifyInputs(ctx context.Context) error {

	for _, raw := range state.q.Objects {
		if err := ctx.Err(); err != nil {
			return err
		}

		obj, err := classifyObject(raw)
		if err != nil {
			return err
		}

		if obj.source != "" {
			state.res.SourcePins++
		}

		switch obj.kind {
		case kindASSet:
			state.asSets = append(state.asSets, sourcedName{source: obj.source, name: obj.name})

		case kindRouteSet:
			state.routeSets = append(state.routeSets, sourcedName{source: obj.source, name: obj.name})

		case kindASN:
			if err := state.addASN(obj.asNum, obj.source); err != nil {
				return err
			}

		case kindPrefix:
			if err := state.addStaticPrefix(ctx, obj.name); err != nil {
				return err
			}

		case kindPrefixRange:
			if err := state.addStaticRange(ctx, obj.name); err != nil {
				return err
			}
		}
	}

	return nil
}

func (state *expandState) addStaticPrefix(ctx context.Context, raw string) error {

	prefix, err := radix.ParsePrefix(raw, state.q.ParseOptions)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidObject, err)
	}

	tree := state.treeForPrefix(prefix.Addr().Is6())
	if tree == nil {
		return fmt.Errorf("%w: %q: %w", ErrInvalidObject, raw, radix.ErrFamilyMismatch)
	}

	if state.q.MaxLen > 0 && uint8(prefix.Bits()) > state.q.MaxLen { //nolint:gosec // Masked prefix Bits is 0..128.
		return nil
	}

	state.suppliedPrefix = true
	if limitErr := irrd.ChargeRoutes(ctx, 1); limitErr != nil {
		return limitErr
	}

	tree.Insert(prefix)
	state.res.Origins.MarkUnknown(prefix, OriginSourceStatic)
	return nil
}

func (state *expandState) remainingRangeBudget() int {

	limit := state.q.MaxExpandedRangePrefixes
	if limit <= 0 {
		limit = radix.DefaultMaxExpandedPrefixes
	}

	return limit - state.expandedRangePrefixes
}

func (state *expandState) addStaticRange(ctx context.Context, raw string) error {

	prefixPart, _, _ := strings.Cut(raw, "^")
	base, err := radix.ParsePrefix(prefixPart, state.q.ParseOptions)
	if err != nil {
		return fmt.Errorf("%w: %q: %w", ErrInvalidObject, raw, err)
	}

	tree := state.treeForPrefix(base.Addr().Is6())
	if tree == nil {
		return fmt.Errorf("%w: %q: %w", ErrInvalidObject, raw, radix.ErrFamilyMismatch)
	}

	remaining := state.remainingRangeBudget()
	if remaining <= 0 {
		return radix.ErrRangeTooLarge
	}

	expanded, err := radix.ExpandRange(raw, state.q.ParseOptions, state.q.MaxLen, remaining)
	if err != nil {
		if errors.Is(err, radix.ErrRangeTooLarge) {
			return err
		}

		return fmt.Errorf("%w: %w", ErrInvalidObject, err)
	}

	for _, prefix := range expanded {
		state.suppliedPrefix = true
		if limitErr := irrd.ChargeRoutes(ctx, 1); limitErr != nil {
			return limitErr
		}

		tree.Insert(prefix)
		state.res.Origins.MarkUnknown(prefix, OriginSourceStatic)
	}

	state.expandedRangePrefixes += len(expanded)
	return nil
}

func (state *expandState) addIRRPrefix(ctx context.Context, tok string, origin asn.ASN, source string) error {

	if strings.ContainsRune(tok, '^') {
		return state.addIRRRange(ctx, tok, origin, source)
	}

	prefix, parseErr := radix.ParsePrefix(tok, state.q.ParseOptions)
	if parseErr != nil {
		return nil //nolint:nilerr // Registry data can contain non-prefix tokens.
	}

	tree := state.treeForPrefix(prefix.Addr().Is6())
	if tree == nil || (state.q.MaxLen > 0 && prefix.Bits() > int(state.q.MaxLen)) {
		return nil
	}

	if err := irrd.ChargeRoutes(ctx, 1); err != nil {
		return err
	}

	tree.Insert(prefix)
	state.recordPrefixOrigin(prefix, origin, source)
	return nil
}

func (state *expandState) recordPrefixOrigin(prefix netip.Prefix, origin asn.ASN, source string) {

	state.suppliedPrefix = true
	if origin != 0 {
		state.res.Origins.AddOrigin(prefix, origin, source)
		return
	}

	state.res.Origins.MarkUnknown(prefix, source)
}

func (state *expandState) addIRRRange(ctx context.Context, tok string, origin asn.ASN, source string) error {

	prefixPart, _, _ := strings.Cut(tok, "^")
	base, err := radix.ParsePrefix(prefixPart, state.q.ParseOptions)
	if err != nil {
		return nil //nolint:nilerr // Dirty IRR tokens are skipped silently.
	}

	tree := state.treeForPrefix(base.Addr().Is6())
	if tree == nil {
		return nil
	}

	remaining := state.remainingRangeBudget()
	if remaining <= 0 {
		return radix.ErrRangeTooLarge
	}

	expanded, rangeErr := radix.ExpandRange(tok, state.q.ParseOptions, state.q.MaxLen, remaining)
	if errors.Is(rangeErr, radix.ErrRangeTooLarge) {
		return rangeErr
	}

	if rangeErr != nil {
		return nil //nolint:nilerr // Dirty IRR tokens are skipped silently.
	}

	for _, prefix := range expanded {
		if limitErr := irrd.ChargeRoutes(ctx, 1); limitErr != nil {
			return limitErr
		}

		tree.Insert(prefix)
		state.recordPrefixOrigin(prefix, origin, source)
	}

	state.expandedRangePrefixes += len(expanded)
	return nil
}

func (state *expandState) treeForPrefix(isV6 bool) *radix.Tree {

	if isV6 {
		if state.includeV6 {
			return state.res.V6
		}

		return nil
	}

	if state.includeV4 {
		return state.res.V4
	}

	return nil
}

func (state *expandState) addASN(value asn.ASN, source string) error {

	if value == 0 {
		return nil
	}

	if _, stopped := state.stopASNs[value]; stopped {
		state.res.StoplistSkipped++
		return nil
	}

	if !state.q.AllowSpecialASNs && value.IsSpecial() {
		return nil
	}

	if value.Is32Bit() {
		if !state.q.ASN32 && !state.q.ExpandPrefixes {
			// In AS-path/AS-set modes without -3, 4-byte ASNs collapse to AS23456.
			value = asn.TransitionASN
		}
	} else if value.IsTransition() && !state.q.AllowAS23456 {
		return nil
	}

	state.res.ASNs.Add(value)
	if state.res.ASNs.AllocatedBytes() > maxBitmapBytes {
		return fmt.Errorf("%w: sparse address space", ErrTooManyASNs)
	}

	if state.res.ASNs.Len() > state.asnLimit() {
		return fmt.Errorf("%w: limit %d exceeded", ErrTooManyASNs, state.asnLimit())
	}

	if source == "" {
		state.unpinnedASNs.Add(value)
		return nil
	}

	if state.pinnedASNs == nil {
		state.pinnedASNs = make(map[string]*asn.Set)
	}

	bucket, ok := state.pinnedASNs[source]
	if !ok {
		bucket = asn.NewSet()
		state.pinnedASNs[source] = bucket
		state.pinnedOrder = append(state.pinnedOrder, source)
	}

	bucket.Add(value)
	return nil
}

func (state *expandState) expandASSets(ctx context.Context) error {

	if len(state.asSets) == 0 {
		return nil
	}

	if state.canUseAQuery() {
		handled, err := state.tryExpandASSetsViaAQuery(ctx)
		if err != nil {
			return err
		}

		if handled {
			return nil
		}
	}

	if state.q.MaxDepth == 0 && len(state.stop) == 0 {
		return state.expandASSetsFast(ctx, nil)
	}

	if state.q.UseServerExclude && state.canUseServerExclude() {
		err := state.expandASSetsFast(ctx, state.excludeSetNames())
		if err == nil {
			return nil
		}

		if !errors.Is(err, irrd.ErrExcludeUnsupported) {
			return err
		}
	}

	return state.expandASSetsBFS(ctx)
}

func (state *expandState) canUseAQuery() bool {

	if !state.q.UseAQuery || state.q.RequireOrigins || !state.q.ExpandPrefixes ||
		state.q.ValidateASNs || state.q.MaxDepth != 0 || state.q.MaxASNs > 0 {
		return false
	}

	if state.hasPinnedASSet() {
		return false
	}

	if len(state.stop) == 0 {
		return true
	}

	return state.q.UseServerExclude && state.canUseServerExclude()
}

func (state *expandState) hasPinnedASSet() bool {
	return slices.ContainsFunc(state.asSets, func(item sourcedName) bool {
		return item.source != ""
	})
}

func (state *expandState) canUseServerExclude() bool {

	if state.q.MaxDepth != 0 || len(state.stop) == 0 || len(state.stopASNs) > 0 {
		return false
	}

	for _, raw := range state.q.Stoplist {
		if !isSubSetToken(raw) {
			return false
		}
	}

	// IRRd's !e does not exclude the root query target itself; fall back to BFS
	// if any root AS-SET is directly listed in EXCEPT.
	return !slices.ContainsFunc(state.asSets, state.isStoppedName)
}

func (state *expandState) excludeSetNames() []string {

	names := make([]string, 0, len(state.q.Stoplist))
	for _, raw := range state.q.Stoplist {
		names = append(names, strings.ToUpper(raw))
	}

	return names
}

func (state *expandState) tryExpandASSetsViaAQuery(ctx context.Context) (bool, error) {

	var probe irrd.Response
	err := state.visit(ctx, state.q.Sources, nil, []string{"!a"}, func(_ int, reply irrd.Response) error {
		probe = reply
		return nil
	})
	if err != nil {
		return false, err
	}

	if probe.Code != 'F' || !strings.Contains(probe.Message, "Missing required set name") {
		return false, nil
	}

	var excludes []string
	if len(state.stop) > 0 {
		excludes = state.excludeSetNames()
	}

	seen := make(map[string]struct{}, len(state.asSets))
	var cmds []string
	var cmdNames []string
	for _, item := range state.asSets {
		upper := strings.ToUpper(item.name)
		if _, dup := seen[upper]; dup {
			continue
		}

		seen[upper] = struct{}{}
		if state.includeV4 {
			cmds = append(cmds, "!a4"+item.name)
			cmdNames = append(cmdNames, item.name)
		}

		if state.includeV6 {
			cmds = append(cmds, "!a6"+item.name)
			cmdNames = append(cmdNames, item.name)
		}
	}

	err = state.visit(ctx, state.q.Sources, excludes, cmds, func(i int, resp irrd.Response) error {

		if resp.Code == 'D' {
			state.recordMissing(cmdNames[i])
		}

		return state.processAQueryResponse(ctx, cmds[i], resp)
	})
	if errors.Is(err, irrd.ErrExcludeUnsupported) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	return true, nil
}

func (state *expandState) processAQueryResponse(ctx context.Context, cmd string, resp irrd.Response) error {

	switch resp.Code {
	case 'A':
		for _, tok := range resp.Tokens {
			if cancelErr := ctx.Err(); cancelErr != nil {
				return cancelErr
			}

			if err := state.addIRRPrefix(ctx, tok, 0, OriginSourceIRR); err != nil {
				return err
			}
		}

		return nil

	case 'C', 'D':
		return nil

	default:
		return resp.Err(cmd)
	}
}

func (state *expandState) expandASSetsFast(ctx context.Context, excludes []string) error {

	seen := make(map[sourceKey]struct{}, len(state.asSets))
	groups := groupBySource(state.asSets, seen)

	for _, grp := range groups {
		cmds := make([]string, len(grp.names))
		for i, name := range grp.names {
			cmds[i] = "!i" + name + ",1"
		}

		err := state.visit(ctx, state.sourcesFor(grp.source), excludes, cmds, func(i int, resp irrd.Response) error {

			if resp.Code == 'D' {
				state.recordMissing(grp.names[i])
			}

			return state.processFastASSetResponse(ctx, cmds[i], resp)
		})
		if err != nil {
			return err
		}

	}

	return nil
}

func (state *expandState) processFastASSetResponse(ctx context.Context, cmd string, resp irrd.Response) error {

	switch resp.Code {
	case 'A':
		for _, tok := range resp.Tokens {
			if cancelErr := ctx.Err(); cancelErr != nil {
				return cancelErr
			}

			if strings.EqualFold(tok, "ANY") || !hasPrefixFold(tok, "AS") {
				continue
			}

			a, err := asn.Parse(tok)
			if err != nil || a == 0 {
				continue
			}

			if err := state.addASN(a, ""); err != nil {
				return err
			}
		}

		return nil

	case 'C', 'D':
		return nil

	default:
		return resp.Err(cmd)
	}
}

func (state *expandState) expandASSetsBFS(ctx context.Context) error {

	visited := make(map[string]struct{}, len(state.asSets))
	rootItems := state.collectBFSRootItems(visited)
	if len(rootItems) == 0 {
		return nil
	}

	// Wave 0 honors per-object pinned sources ("SOURCE::AS-SET").
	state.res.BFSWaves++
	var nextWave []string
	for _, grp := range groupBySource(rootItems, nil) {
		if err := state.queryBFSWave(ctx, state.sourcesFor(grp.source), grp.names, 0, visited, &nextWave); err != nil {
			return err
		}
	}

	// Subsequent waves expand unpinned child AS-SETs against default Query.Sources.
	for depth := 1; len(nextWave) > 0; depth++ {
		state.res.BFSWaves++
		wave := nextWave
		nextWave = nil

		if err := state.queryBFSWave(ctx, state.q.Sources, wave, depth, visited, &nextWave); err != nil {
			return err
		}
	}

	return nil
}

func (state *expandState) collectBFSRootItems(visited map[string]struct{}) []sourcedName {

	rootSeen := make(map[sourceKey]struct{}, len(state.asSets))
	var rootItems []sourcedName

	for _, item := range state.asSets {
		if state.isStoppedName(item) {
			state.res.StoplistSkipped++
			continue
		}

		upper := strings.ToUpper(item.name)
		key := sourceKey{source: item.source, upper: upper}
		if _, dup := rootSeen[key]; dup {
			continue
		}

		rootSeen[key] = struct{}{}
		visited[upper] = struct{}{}
		rootItems = append(rootItems, item)
	}

	return rootItems
}

func (state *expandState) queryBFSWave(
	ctx context.Context,
	sources, names []string,
	depth int,
	visited map[string]struct{},
	nextWave *[]string,
) error {

	cmds := make([]string, len(names))
	for i, name := range names {
		cmds[i] = "!i" + name
	}

	return state.visit(ctx, sources, nil, cmds, func(i int, resp irrd.Response) error {

		if depth == 0 && resp.Code == 'D' {
			state.recordMissing(names[i])
		}

		return state.processBFSResponse(ctx, cmds[i], resp, depth, visited, nextWave)
	})
}

func (state *expandState) processBFSResponse(ctx context.Context,
	cmd string,
	resp irrd.Response,
	depth int,
	visited map[string]struct{},
	nextWave *[]string,
) error {

	switch resp.Code {
	case 'A':
		for _, tok := range resp.Tokens {
			if cancelErr := ctx.Err(); cancelErr != nil {
				return cancelErr
			}

			if err := state.processBFSToken(tok, depth, visited, nextWave); err != nil {
				return err
			}
		}

		return nil

	case 'C', 'D':
		return nil

	default:
		return resp.Err(cmd)
	}
}

func (state *expandState) processBFSToken(
	tok string,
	depth int,
	visited map[string]struct{},
	nextWave *[]string,
) error {

	if hasDisallowedChars(tok) || strings.EqualFold(tok, "ANY") {
		return nil
	}

	const maxVisited = 50000
	if len(visited) >= maxVisited && isSubSetToken(tok) {
		return fmt.Errorf("%w: set traversal", irrd.ErrPayloadTooLarge)
	}

	if isSubSetToken(tok) {
		upper := strings.ToUpper(tok)
		if _, seen := visited[upper]; seen {
			return nil
		}

		if _, stopped := state.stop[upper]; stopped {
			state.res.StoplistSkipped++
			return nil
		}

		if state.q.MaxDepth == 0 || depth+1 < state.q.MaxDepth {
			visited[upper] = struct{}{}
			*nextWave = append(*nextWave, tok)
		}

		return nil
	}

	if !hasPrefixFold(tok, "AS") {
		return nil
	}

	if _, stopped := state.stop[strings.ToUpper(tok)]; stopped {
		state.res.StoplistSkipped++
		return nil
	}

	if a, err := asn.Parse(tok); err == nil && a != 0 {
		return state.addASN(a, "")
	}

	return nil
}

func (state *expandState) expandRouteSets(ctx context.Context) error {

	if !state.q.ExpandPrefixes || len(state.routeSets) == 0 {
		return nil
	}

	seen := make(map[sourceKey]struct{}, len(state.routeSets))
	groups := groupBySource(state.routeSets, seen)

	for _, grp := range groups {
		cmds := make([]string, len(grp.names))
		for i, name := range grp.names {
			cmds[i] = "!i" + name + ",1"
		}

		err := state.visit(ctx, state.sourcesFor(grp.source), nil, cmds, func(i int, resp irrd.Response) error {

			if resp.Code == 'D' {
				state.recordMissing(grp.names[i])
			}

			return state.processPrefixResponse(ctx, cmds[i], resp)
		})
		if err != nil {
			return err
		}

	}

	return nil
}

func (state *expandState) recordMissing(name string) {
	if !slices.Contains(state.res.MissingObjects, name) {
		state.res.MissingObjects = append(state.res.MissingObjects, name)
	}
}

func (state *expandState) processPrefixResponse(ctx context.Context, cmd string, resp irrd.Response) error {

	switch resp.Code {
	case 'A':
		for _, tok := range resp.Tokens {
			if cancelErr := ctx.Err(); cancelErr != nil {
				return cancelErr
			}

			if err := state.addIRRPrefix(ctx, tok, 0, OriginSourceRouteSet); err != nil {
				return err
			}
		}

		return nil

	case 'C', 'D':
		return nil

	default:
		return resp.Err(cmd)
	}
}

func (state *expandState) expandASNRoutes(ctx context.Context) error {

	if (!state.q.ExpandPrefixes && !state.q.ValidateASNs) || state.res.ASNs.Len() == 0 {
		return nil
	}

	var validated map[asn.ASN]bool
	if state.q.ValidateASNs {
		validated = make(map[asn.ASN]bool, state.res.ASNs.Len())
	}

	if state.unpinnedASNs.Len() > 0 {
		if err := state.queryASNRouteBucket(ctx, state.q.Sources, state.unpinnedASNs, validated); err != nil {
			return err
		}
	}

	for _, src := range state.pinnedOrder {
		if err := state.queryASNRouteBucket(ctx, []string{src}, state.pinnedASNs[src], validated); err != nil {
			return err
		}
	}

	if state.q.ValidateASNs {
		var toDelete []asn.ASN
		for a := range state.res.ASNs.All() {
			if !validated[a] {
				toDelete = append(toDelete, a)
			}
		}

		for _, a := range toDelete {
			state.res.ASNs.Delete(a)
		}

		state.res.PrunedASNs = len(toDelete)
	}

	return nil
}

func (state *expandState) queryASNRouteBucket(
	ctx context.Context,
	sources []string,
	set *asn.Set,
	validated map[asn.ASN]bool,
) error {

	cmds, cmdASNs := state.buildASNRouteCommands(set)
	sourceLabel := OriginSourceIRR
	if len(sources) == 1 && strings.TrimSpace(sources[0]) != "" {
		sourceLabel = strings.ToUpper(strings.TrimSpace(sources[0]))
	}

	return state.visit(ctx, sources, nil, cmds, func(i int, resp irrd.Response) error {
		return state.processASNRouteResponse(ctx, cmds[i], cmdASNs[i], sourceLabel, resp, validated)
	})
}

func (state *expandState) buildASNRouteCommands(set *asn.Set) ([]string, []asn.ASN) {

	multiplier := 0
	if state.includeV4 {
		multiplier++
	}

	if state.includeV6 {
		multiplier++
	}

	cmds := make([]string, 0, set.Len()*multiplier)
	cmdASNs := make([]asn.ASN, 0, set.Len()*multiplier)

	for first := range set.All() {
		plain := first.FormatAsplain()
		if state.includeV4 {
			cmds = append(cmds, "!gas"+plain)
			cmdASNs = append(cmdASNs, first)
		}

		if state.includeV6 {
			cmds = append(cmds, "!6as"+plain)
			cmdASNs = append(cmdASNs, first)
		}
	}

	return cmds, cmdASNs
}

func (state *expandState) processASNRouteResponse(ctx context.Context,
	cmd string,
	value asn.ASN,
	sourceLabel string,
	resp irrd.Response,
	validated map[asn.ASN]bool,
) error {

	switch resp.Code {
	case 'A':
		if validated != nil {
			validated[value] = true
		}

		if state.q.ExpandPrefixes {
			for _, tok := range resp.Tokens {
				if cancelErr := ctx.Err(); cancelErr != nil {
					return cancelErr
				}

				if err := state.addIRRPrefix(ctx, tok, value, sourceLabel); err != nil {
					return err
				}
			}
		}

		return nil

	case 'C', 'D':
		// No routes registered for this ASN; ValidateASNs prunes unvalidated ASNs below.
		return nil

	default:
		return resp.Err(cmd)
	}
}

func (state *expandState) resolveUnknownOrigins(ctx context.Context) error {

	var (
		prefixes []netip.Prefix
		cmds     []string
	)

	for prefix, info := range state.res.Origins.All() {
		if err := ctx.Err(); err != nil {
			return err
		}

		if len(info.ASNs) == 0 && info.Unknown {
			prefixes = append(prefixes, prefix)
			cmds = append(cmds, "!r"+prefix.String()+",o")
		}
	}

	return state.visit(ctx, state.q.Sources, nil, cmds, func(i int, resp irrd.Response) error {

		if resp.Code == 'C' || resp.Code == 'D' {
			return nil
		}

		if resp.Code != 'A' {
			return resp.Err(cmds[i])
		}

		discovered, err := parseOrigins(ctx, resp.Tokens)
		if err != nil {
			return err
		}

		if len(discovered) > 0 {
			state.res.Origins.SetResolvedOrigins(prefixes[i], discovered, OriginSourceIRR)
		}
		return nil
	})
}

func (state *expandState) sourcesFor(pinned string) []string {

	if pinned != "" {
		return []string{pinned}
	}

	return state.q.Sources
}

func (state *expandState) visit(
	ctx context.Context, sources, excludes, commands []string, visit func(int, irrd.Response) error,
) error {

	if len(commands) == 0 {
		return nil
	}

	if state.engine.querier == nil {
		return ErrNilQuerier
	}

	req := &irrd.BatchRequest{Backend: state.q.Backend, Addr: state.q.Addr, Sources: sources, ExcludeSets: excludes,
		Commands: commands, Sequential: state.q.Sequential}
	start := time.Now()
	err := irrd.QueryChunks(ctx, state.engine.querier, req, visit)
	state.res.IRRdDuration += time.Since(start)
	state.res.IRRdQueries += len(commands)
	return err
}

func (state *expandState) asnLimit() int {

	const defaultASNs = 50000
	if state.q.MaxASNs == 0 {
		return defaultASNs
	}

	return state.q.MaxASNs
}

func parseOrigins(ctx context.Context, tokens []string) ([]asn.ASN, error) {

	var discovered []asn.ASN
	for _, tok := range tokens {
		if cancelErr := ctx.Err(); cancelErr != nil {
			return nil, cancelErr
		}

		value, parseErr := asn.Parse(tok)
		if parseErr != nil || value == 0 {
			return nil, fmt.Errorf("invalid origin reply: %w", irrd.ErrMalformedReply)
		}

		discovered = append(discovered, value)
	}

	return discovered, nil
}
