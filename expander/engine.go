package expander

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

// Engine is a stateless, concurrency-safe IRR expansion engine.
// A single Engine may be shared safely across goroutines.
type Engine struct {
	querier irrd.Querier
}

// NewEngine constructs an [Engine] backed by q.
// A nil querier is permitted when [Engine.Expand] is used exclusively with
// static prefixes or ranges; any query requiring IRRd access returns
// [ErrNilQuerier].
func NewEngine(q irrd.Querier) *Engine {
	return &Engine{querier: q}
}

// Expand resolves q's IRR objects into an immutable [RawResult] containing raw
// IPv4/IPv6 [radix.Tree] instances and the expanded [asn.Set].
//
// Static prefix-only queries and direct-ASN queries that require neither prefix
// expansion nor ASN validation complete without invoking the underlying
// [irrd.Querier].
func (e *Engine) Expand(ctx context.Context, q *Query) (*RawResult, error) {

	if q == nil {
		return nil, fmt.Errorf("%w: nil query", ErrInvalidQuery)
	}

	if q.MaxDepth < 0 {
		return nil, fmt.Errorf("%w: negative max depth %d", ErrInvalidQuery, q.MaxDepth)
	}

	if q.MaxASNs < 0 {
		return nil, fmt.Errorf("%w: negative max ASNs %d", ErrInvalidQuery, q.MaxASNs)
	}

	st := newExpandState(e, q)
	if err := st.initStoplist(); err != nil {
		return nil, err
	}

	if err := st.classifyInputs(); err != nil {
		return nil, err
	}

	if err := st.expandASSets(ctx); err != nil {
		return nil, err
	}

	if err := st.expandRouteSets(ctx); err != nil {
		return nil, err
	}

	if err := st.expandASNRoutes(ctx); err != nil {
		return nil, err
	}

	if st.q.ResolveUnknownOrigins {
		if err := st.resolveUnknownOrigins(ctx); err != nil {
			return nil, err
		}
	}

	return st.res, nil
}

type sourcedName struct {
	source string
	name   string
}

type expandState struct {
	engine    *Engine
	q         *Query
	includeV4 bool
	includeV6 bool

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

func newExpandState(engine *Engine, q *Query) *expandState {

	includeV4 := q.IncludeV4
	includeV6 := q.IncludeV6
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
		q:            q,
		includeV4:    includeV4,
		includeV6:    includeV6,
		res:          res,
		unpinnedASNs: asn.NewSet(),
	}
}

func (s *expandState) initStoplist() error {

	if len(s.q.Stoplist) == 0 {
		return nil
	}

	s.stop = make(map[string]struct{}, len(s.q.Stoplist))
	s.stopASNs = make(map[asn.ASN]struct{})

	for _, raw := range s.q.Stoplist {
		if hasDisallowedChars(raw) {
			return fmt.Errorf("%w: invalid stoplist entry %q", ErrInvalidObject, raw)
		}

		s.stop[strings.ToUpper(raw)] = struct{}{}

		if hasPrefixFold(raw, "AS") && !strings.ContainsAny(raw, "-:") {
			if a, err := asn.Parse(raw); err == nil && a != 0 {
				s.stopASNs[a] = struct{}{}
				s.stop["AS"+a.FormatAsplain()] = struct{}{}
			}
		}
	}

	return nil
}

func (s *expandState) isStoppedName(obj sourcedName) bool {

	if len(s.stop) == 0 {
		return false
	}

	upper := strings.ToUpper(obj.name)
	if _, ok := s.stop[upper]; ok {
		return true
	}

	if obj.source != "" {
		_, ok := s.stop[obj.source+"::"+upper]
		return ok
	}

	return false
}

func (s *expandState) classifyInputs() error {

	for _, raw := range s.q.Objects {
		obj, err := classifyObject(raw)
		if err != nil {
			return err
		}

		if obj.source != "" {
			s.res.SourcePins++
		}

		switch obj.kind {
		case kindASSet:
			s.asSets = append(s.asSets, sourcedName{source: obj.source, name: obj.name})

		case kindRouteSet:
			s.routeSets = append(s.routeSets, sourcedName{source: obj.source, name: obj.name})

		case kindASN:
			if err := s.addASN(obj.asNum, obj.source); err != nil {
				return err
			}

		case kindPrefix:
			if err := s.addStaticPrefix(obj.name); err != nil {
				return err
			}

		case kindPrefixRange:
			if err := s.addStaticRange(obj.name); err != nil {
				return err
			}
		}
	}

	return nil
}

func (s *expandState) addStaticPrefix(raw string) error {

	p, err := radix.ParsePrefix(raw, s.q.ParseOptions)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidObject, err)
	}

	tree := s.treeForPrefix(p.Addr().Is6())
	if tree == nil {
		return fmt.Errorf("%w: %q: %w", ErrInvalidObject, raw, radix.ErrFamilyMismatch)
	}

	if s.q.MaxLen > 0 && uint8(p.Bits()) > s.q.MaxLen { //nolint:gosec // Masked prefix Bits is 0..128.
		return nil
	}

	tree.Insert(p)
	s.res.Origins.MarkUnknown(p, OriginSourceStatic)
	return nil
}

func (s *expandState) remainingRangeBudget() int {

	limit := s.q.MaxExpandedRangePrefixes
	if limit <= 0 {
		limit = radix.DefaultMaxExpandedPrefixes
	}

	return limit - s.expandedRangePrefixes
}

func (s *expandState) addStaticRange(raw string) error {

	prefixPart, _, _ := strings.Cut(raw, "^")
	base, err := radix.ParsePrefix(prefixPart, s.q.ParseOptions)
	if err != nil {
		return fmt.Errorf("%w: %q: %w", ErrInvalidObject, raw, err)
	}

	tree := s.treeForPrefix(base.Addr().Is6())
	if tree == nil {
		return fmt.Errorf("%w: %q: %w", ErrInvalidObject, raw, radix.ErrFamilyMismatch)
	}

	remaining := s.remainingRangeBudget()
	if remaining <= 0 {
		return radix.ErrRangeTooLarge
	}

	expanded, err := radix.ExpandRange(raw, s.q.ParseOptions, s.q.MaxLen, remaining)
	if err != nil {
		if errors.Is(err, radix.ErrRangeTooLarge) {
			return err
		}

		return fmt.Errorf("%w: %w", ErrInvalidObject, err)
	}

	for _, p := range expanded {
		tree.Insert(p)
		s.res.Origins.MarkUnknown(p, OriginSourceStatic)
	}

	s.expandedRangePrefixes += len(expanded)
	return nil
}

func (s *expandState) addIRRPrefix(tok string, origin asn.ASN, source string) error {

	if strings.ContainsRune(tok, '^') {
		return s.addIRRRange(tok, origin, source)
	}

	if p, err := radix.ParsePrefix(tok, s.q.ParseOptions); err == nil {
		if tree := s.treeForPrefix(p.Addr().Is6()); tree != nil {
			if s.q.MaxLen == 0 || uint8(p.Bits()) <= s.q.MaxLen { //nolint:gosec // Masked prefix Bits is 0..128.
				tree.Insert(p)
				s.recordPrefixOrigin(p, origin, source)
			}
		}
	}

	return nil
}

func (s *expandState) recordPrefixOrigin(p netip.Prefix, origin asn.ASN, source string) {
	if origin != 0 {
		s.res.Origins.AddOrigin(p, origin, source)
		return
	}

	s.res.Origins.MarkUnknown(p, source)
}

func (s *expandState) addIRRRange(tok string, origin asn.ASN, source string) error {

	prefixPart, _, _ := strings.Cut(tok, "^")
	base, err := radix.ParsePrefix(prefixPart, s.q.ParseOptions)
	if err != nil {
		return nil //nolint:nilerr // Dirty IRR tokens are skipped silently.
	}

	tree := s.treeForPrefix(base.Addr().Is6())
	if tree == nil {
		return nil
	}

	remaining := s.remainingRangeBudget()
	if remaining <= 0 {
		return radix.ErrRangeTooLarge
	}

	expanded, rangeErr := radix.ExpandRange(tok, s.q.ParseOptions, s.q.MaxLen, remaining)
	if errors.Is(rangeErr, radix.ErrRangeTooLarge) {
		return rangeErr
	}

	if rangeErr != nil {
		return nil //nolint:nilerr // Dirty IRR tokens are skipped silently.
	}

	for _, p := range expanded {
		tree.Insert(p)
		s.recordPrefixOrigin(p, origin, source)
	}

	s.expandedRangePrefixes += len(expanded)
	return nil
}

func (s *expandState) treeForPrefix(isV6 bool) *radix.Tree {

	if isV6 {
		if s.includeV6 {
			return s.res.V6
		}

		return nil
	}

	if s.includeV4 {
		return s.res.V4
	}

	return nil
}

func (s *expandState) addASN(a asn.ASN, source string) error {

	if a == 0 {
		return nil
	}

	if _, stopped := s.stopASNs[a]; stopped {
		s.res.StoplistSkipped++
		return nil
	}

	if !s.q.AllowSpecialASNs && a.IsSpecial() {
		return nil
	}

	if a.Is32Bit() {
		if !s.q.ASN32 && !s.q.ExpandPrefixes {
			// In AS-path/AS-set modes without -3, 4-byte ASNs collapse to AS23456.
			a = asn.TransitionASN
		}
	} else if a.IsTransition() && !s.q.AllowAS23456 {
		return nil
	}

	s.res.ASNs.Add(a)
	if s.q.MaxASNs > 0 && s.res.ASNs.Len() > s.q.MaxASNs {
		return fmt.Errorf("%w: limit %d exceeded", ErrTooManyASNs, s.q.MaxASNs)
	}

	if source == "" {
		s.unpinnedASNs.Add(a)
		return nil
	}

	if s.pinnedASNs == nil {
		s.pinnedASNs = make(map[string]*asn.Set)
	}

	bucket, ok := s.pinnedASNs[source]
	if !ok {
		bucket = asn.NewSet()
		s.pinnedASNs[source] = bucket
		s.pinnedOrder = append(s.pinnedOrder, source)
	}

	bucket.Add(a)
	return nil
}

func (s *expandState) expandASSets(ctx context.Context) error {

	if len(s.asSets) == 0 {
		return nil
	}

	if s.canUseAQuery() {
		handled, err := s.tryExpandASSetsViaAQuery(ctx)
		if err != nil {
			return err
		}

		if handled {
			return nil
		}
	}

	if s.q.MaxDepth == 0 && len(s.stop) == 0 {
		return s.expandASSetsFast(ctx, nil)
	}

	if s.q.UseServerExclude && s.canUseServerExclude() {
		err := s.expandASSetsFast(ctx, s.excludeSetNames())
		if err == nil {
			return nil
		}

		if !errors.Is(err, irrd.ErrExcludeUnsupported) {
			return err
		}
	}

	return s.expandASSetsBFS(ctx)
}

func (s *expandState) canUseAQuery() bool {

	if !s.q.UseAQuery || s.q.RequireOrigins || !s.q.ExpandPrefixes || s.q.ValidateASNs || s.q.MaxDepth != 0 || s.q.MaxASNs > 0 {
		return false
	}

	if s.hasPinnedASSet() {
		return false
	}

	if len(s.stop) == 0 {
		return true
	}

	return s.q.UseServerExclude && s.canUseServerExclude()
}

func (s *expandState) hasPinnedASSet() bool {
	return slices.ContainsFunc(s.asSets, func(item sourcedName) bool {
		return item.source != ""
	})
}

func (s *expandState) canUseServerExclude() bool {

	if s.q.MaxDepth != 0 || len(s.stop) == 0 || len(s.stopASNs) > 0 {
		return false
	}

	for _, raw := range s.q.Stoplist {
		if !isSubSetToken(raw) {
			return false
		}
	}

	// IRRd's !e does not exclude the root query target itself; fall back to BFS
	// if any root AS-SET is directly listed in EXCEPT.
	return !slices.ContainsFunc(s.asSets, s.isStoppedName)
}

func (s *expandState) excludeSetNames() []string {

	names := make([]string, 0, len(s.q.Stoplist))
	for _, raw := range s.q.Stoplist {
		names = append(names, strings.ToUpper(raw))
	}

	return names
}

func (s *expandState) tryExpandASSetsViaAQuery(ctx context.Context) (bool, error) {

	resps, err := s.queryBatchWithExcludes(ctx, s.q.Sources, nil, []string{"!a"})
	if err != nil {
		return false, err
	}

	if len(resps) != 1 || resps[0].Code != 'F' || !strings.Contains(resps[0].Message, "Missing required set name") {
		return false, nil
	}

	var excludes []string
	if len(s.stop) > 0 {
		excludes = s.excludeSetNames()
	}

	seen := make(map[string]struct{}, len(s.asSets))
	var cmds []string
	var cmdNames []string
	for _, item := range s.asSets {
		upper := strings.ToUpper(item.name)
		if _, dup := seen[upper]; dup {
			continue
		}

		seen[upper] = struct{}{}
		if s.includeV4 {
			cmds = append(cmds, "!a4"+item.name)
			cmdNames = append(cmdNames, item.name)
		}

		if s.includeV6 {
			cmds = append(cmds, "!a6"+item.name)
			cmdNames = append(cmdNames, item.name)
		}
	}

	aResps, err := s.queryBatchWithExcludes(ctx, s.q.Sources, excludes, cmds)
	if err != nil {
		if errors.Is(err, irrd.ErrExcludeUnsupported) {
			return false, nil
		}

		return false, err
	}

	for i, resp := range aResps {
		if resp.Code == 'D' {
			s.recordMissing(cmdNames[i])
		}

		if err := s.processAQueryResponse(cmds[i], resp); err != nil {
			return false, err
		}
	}

	return true, nil
}

func (s *expandState) processAQueryResponse(cmd string, resp irrd.Response) error {

	switch resp.Code {
	case 'A':
		for _, tok := range resp.Tokens {
			if err := s.addIRRPrefix(tok, 0, OriginSourceIRR); err != nil {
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

type sourceKey struct {
	source string
	upper  string
}

func (s *expandState) expandASSetsFast(ctx context.Context, excludes []string) error {

	seen := make(map[sourceKey]struct{}, len(s.asSets))
	groups := groupBySource(s.asSets, seen)

	for _, grp := range groups {
		cmds := make([]string, len(grp.names))
		for i, name := range grp.names {
			cmds[i] = "!i" + name + ",1"
		}

		resps, err := s.queryBatchWithExcludes(ctx, s.sourcesFor(grp.source), excludes, cmds)
		if err != nil {
			return err
		}

		for i, resp := range resps {
			if resp.Code == 'D' {
				s.recordMissing(grp.names[i])
			}

			if err := s.processFastASSetResponse(cmds[i], resp); err != nil {
				return err
			}
		}
	}

	return nil
}

func (s *expandState) processFastASSetResponse(cmd string, resp irrd.Response) error {

	switch resp.Code {
	case 'A':
		for _, tok := range resp.Tokens {
			if strings.EqualFold(tok, "ANY") || !hasPrefixFold(tok, "AS") {
				continue
			}

			a, err := asn.Parse(tok)
			if err != nil || a == 0 {
				continue
			}

			if err := s.addASN(a, ""); err != nil {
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

func (s *expandState) expandASSetsBFS(ctx context.Context) error {

	visited := make(map[string]struct{}, len(s.asSets))
	rootItems := s.collectBFSRootItems(visited)
	if len(rootItems) == 0 {
		return nil
	}

	// Wave 0 honors per-object pinned sources ("SOURCE::AS-SET").
	s.res.BFSWaves++
	var nextWave []string
	for _, grp := range groupBySource(rootItems, nil) {
		if err := s.queryBFSWave(ctx, s.sourcesFor(grp.source), grp.names, 0, visited, &nextWave); err != nil {
			return err
		}
	}

	// Subsequent waves expand unpinned child AS-SETs against default Query.Sources.
	for depth := 1; len(nextWave) > 0; depth++ {
		s.res.BFSWaves++
		wave := nextWave
		nextWave = nil

		if err := s.queryBFSWave(ctx, s.q.Sources, wave, depth, visited, &nextWave); err != nil {
			return err
		}
	}

	return nil
}

func (s *expandState) collectBFSRootItems(visited map[string]struct{}) []sourcedName {

	rootSeen := make(map[sourceKey]struct{}, len(s.asSets))
	var rootItems []sourcedName

	for _, item := range s.asSets {
		if s.isStoppedName(item) {
			s.res.StoplistSkipped++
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

func (s *expandState) queryBFSWave(ctx context.Context, sources, names []string, depth int, visited map[string]struct{}, nextWave *[]string) error {

	cmds := make([]string, len(names))
	for i, name := range names {
		cmds[i] = "!i" + name
	}

	resps, err := s.queryBatch(ctx, sources, cmds)
	if err != nil {
		return err
	}

	for i, resp := range resps {
		if depth == 0 && resp.Code == 'D' {
			s.recordMissing(names[i])
		}

		if err := s.processBFSResponse(cmds[i], resp, depth, visited, nextWave); err != nil {
			return err
		}
	}

	return nil
}

func (s *expandState) processBFSResponse(cmd string, resp irrd.Response, depth int, visited map[string]struct{}, nextWave *[]string) error {

	switch resp.Code {
	case 'A':
		for _, tok := range resp.Tokens {
			if err := s.processBFSToken(tok, depth, visited, nextWave); err != nil {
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

func (s *expandState) processBFSToken(tok string, depth int, visited map[string]struct{}, nextWave *[]string) error {

	if hasDisallowedChars(tok) || strings.EqualFold(tok, "ANY") {
		return nil
	}

	if isSubSetToken(tok) {
		upper := strings.ToUpper(tok)
		if _, seen := visited[upper]; seen {
			return nil
		}

		if _, stopped := s.stop[upper]; stopped {
			s.res.StoplistSkipped++
			return nil
		}

		if s.q.MaxDepth == 0 || depth+1 < s.q.MaxDepth {
			visited[upper] = struct{}{}
			*nextWave = append(*nextWave, tok)
		}

		return nil
	}

	if !hasPrefixFold(tok, "AS") {
		return nil
	}

	if _, stopped := s.stop[strings.ToUpper(tok)]; stopped {
		s.res.StoplistSkipped++
		return nil
	}

	if a, err := asn.Parse(tok); err == nil && a != 0 {
		return s.addASN(a, "")
	}

	return nil
}

func (s *expandState) expandRouteSets(ctx context.Context) error {

	if !s.q.ExpandPrefixes || len(s.routeSets) == 0 {
		return nil
	}

	seen := make(map[sourceKey]struct{}, len(s.routeSets))
	groups := groupBySource(s.routeSets, seen)

	for _, grp := range groups {
		cmds := make([]string, len(grp.names))
		for i, name := range grp.names {
			cmds[i] = "!i" + name + ",1"
		}

		resps, err := s.queryBatch(ctx, s.sourcesFor(grp.source), cmds)
		if err != nil {
			return err
		}

		for i, resp := range resps {
			if resp.Code == 'D' {
				s.recordMissing(grp.names[i])
			}

			if err := s.processPrefixResponse(cmds[i], resp); err != nil {
				return err
			}
		}
	}

	return nil
}

func (s *expandState) recordMissing(name string) {
	if !slices.Contains(s.res.MissingObjects, name) {
		s.res.MissingObjects = append(s.res.MissingObjects, name)
	}
}

func (s *expandState) processPrefixResponse(cmd string, resp irrd.Response) error {

	switch resp.Code {
	case 'A':
		for _, tok := range resp.Tokens {
			if err := s.addIRRPrefix(tok, 0, OriginSourceRouteSet); err != nil {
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

func (s *expandState) expandASNRoutes(ctx context.Context) error {

	if (!s.q.ExpandPrefixes && !s.q.ValidateASNs) || s.res.ASNs.Len() == 0 {
		return nil
	}

	var validated map[asn.ASN]bool
	if s.q.ValidateASNs {
		validated = make(map[asn.ASN]bool, s.res.ASNs.Len())
	}

	if s.unpinnedASNs.Len() > 0 {
		if err := s.queryASNRouteBucket(ctx, s.q.Sources, s.unpinnedASNs, validated); err != nil {
			return err
		}
	}

	for _, src := range s.pinnedOrder {
		if err := s.queryASNRouteBucket(ctx, []string{src}, s.pinnedASNs[src], validated); err != nil {
			return err
		}
	}

	if s.q.ValidateASNs {
		var toDelete []asn.ASN
		for a := range s.res.ASNs.All() {
			if !validated[a] {
				toDelete = append(toDelete, a)
			}
		}

		for _, a := range toDelete {
			s.res.ASNs.Delete(a)
		}

		s.res.PrunedASNs = len(toDelete)
	}

	return nil
}

func (s *expandState) queryASNRouteBucket(ctx context.Context, sources []string, set *asn.Set, validated map[asn.ASN]bool) error {

	cmds, cmdASNs := s.buildASNRouteCommands(set)
	resps, err := s.queryBatch(ctx, sources, cmds)
	if err != nil {
		return err
	}

	sourceLabel := OriginSourceIRR
	if len(sources) == 1 && strings.TrimSpace(sources[0]) != "" {
		sourceLabel = strings.ToUpper(strings.TrimSpace(sources[0]))
	}

	for i, resp := range resps {
		if err := s.processASNRouteResponse(cmds[i], cmdASNs[i], sourceLabel, resp, validated); err != nil {
			return err
		}
	}

	return nil
}

func (s *expandState) buildASNRouteCommands(set *asn.Set) ([]string, []asn.ASN) {

	multiplier := 0
	if s.includeV4 {
		multiplier++
	}

	if s.includeV6 {
		multiplier++
	}

	cmds := make([]string, 0, set.Len()*multiplier)
	cmdASNs := make([]asn.ASN, 0, set.Len()*multiplier)

	for a := range set.All() {
		plain := a.FormatAsplain()
		if s.includeV4 {
			cmds = append(cmds, "!gas"+plain)
			cmdASNs = append(cmdASNs, a)
		}

		if s.includeV6 {
			cmds = append(cmds, "!6as"+plain)
			cmdASNs = append(cmdASNs, a)
		}
	}

	return cmds, cmdASNs
}

func (s *expandState) processASNRouteResponse(cmd string, a asn.ASN, sourceLabel string, resp irrd.Response, validated map[asn.ASN]bool) error {

	switch resp.Code {
	case 'A':
		if validated != nil {
			validated[a] = true
		}

		if s.q.ExpandPrefixes {
			for _, tok := range resp.Tokens {
				if err := s.addIRRPrefix(tok, a, sourceLabel); err != nil {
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

func (s *expandState) resolveUnknownOrigins(ctx context.Context) error {

	var (
		prefixes []netip.Prefix
		cmds     []string
	)

	for p, info := range s.res.Origins.All() {
		if len(info.ASNs) == 0 && info.Unknown {
			prefixes = append(prefixes, p)
			cmds = append(cmds, "!r"+p.String()+",o")
		}
	}

	if len(cmds) == 0 {
		return nil
	}

	resps, err := s.queryBatch(ctx, s.q.Sources, cmds)
	if err != nil {
		return err
	}

	for i, resp := range resps {
		if resp.Code != 'A' {
			continue
		}

		var discovered []asn.ASN
		for _, tok := range resp.Tokens {
			if a, parseErr := asn.Parse(tok); parseErr == nil && a != 0 {
				discovered = append(discovered, a)
			}
		}

		if len(discovered) > 0 {
			s.res.Origins.SetResolvedOrigins(prefixes[i], discovered, OriginSourceIRR)
		}
	}

	return nil
}

func (s *expandState) sourcesFor(pinned string) []string {

	if pinned != "" {
		return []string{pinned}
	}

	return s.q.Sources
}

func (s *expandState) queryBatch(ctx context.Context, sources, cmds []string) ([]irrd.Response, error) {
	return s.queryBatchWithExcludes(ctx, sources, nil, cmds)
}

func (s *expandState) queryBatchWithExcludes(ctx context.Context, sources, excludes, cmds []string) ([]irrd.Response, error) {

	if len(cmds) == 0 {
		return nil, nil
	}

	if s.engine.querier == nil {
		return nil, ErrNilQuerier
	}

	start := time.Now()
	resps, err := s.engine.querier.QueryBatch(ctx, &irrd.BatchRequest{
		Backend:     s.q.Backend,
		Addr:        s.q.Addr,
		Sources:     sources,
		ExcludeSets: excludes,
		Commands:    cmds,
		Sequential:  s.q.Sequential,
	})

	s.res.IRRdDuration += time.Since(start)
	s.res.IRRdQueries += len(cmds)
	if err != nil {
		return nil, err
	}

	if len(resps) != len(cmds) {
		return nil, fmt.Errorf("%w: expected %d responses, got %d", irrd.ErrMalformedReply, len(cmds), len(resps))
	}

	return resps, nil
}

type sourceGroup struct {
	source string
	names  []string
}

func groupBySource(items []sourcedName, seen map[sourceKey]struct{}) []sourceGroup {

	var groups []sourceGroup
	indexBySource := make(map[string]int)

	for _, item := range items {
		if seen != nil {
			key := sourceKey{source: item.source, upper: strings.ToUpper(item.name)}
			if _, dup := seen[key]; dup {
				continue
			}

			seen[key] = struct{}{}
		}

		idx, ok := indexBySource[item.source]
		if !ok {
			idx = len(groups)
			indexBySource[item.source] = idx
			groups = append(groups, sourceGroup{source: item.source})
		}

		groups[idx].names = append(groups[idx].names, item.name)
	}

	return groups
}
