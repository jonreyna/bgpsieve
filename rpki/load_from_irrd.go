package rpki

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jonreyna/bgpsieve/irrd"
)

// ParsePseudoObjects parses RPSL RPKI pseudo-objects (route/route6 stanzas
// from IRRd 4's RPKI source including optional max-length attributes) and
// returns the valid VRPs plus the count of malformed stanzas skipped.
func ParsePseudoObjects(rpsl string) ([]VRP, int) {

	var (
		vrps      []VRP
		malformed int
		cur       rpslStanza
	)

	flush := func() {

		if !cur.started {
			return
		}

		if v, ok := cur.toVRP(); ok {
			vrps = append(vrps, v)
		} else {
			malformed++
		}

		cur = rpslStanza{}
	}

	for rawLine := range strings.SplitSeq(rpsl, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			flush()
			continue
		}

		if strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}

		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}

		lookupKey := strings.ToLower(strings.TrimSpace(key))
		value := strings.TrimSpace(val)

		// Starting a new route/route6 attribute begins a fresh stanza even
		// when blank lines were omitted.
		if (lookupKey == rpslKeyRoute || lookupKey == rpslKeyRoute6) && cur.started {
			flush()
		}

		cur.applyField(lookupKey, value)
	}

	flush()
	return vrps, malformed
}

// ParsePseudoObjectTokens parses whitespace-tokenized RPSL RPKI pseudo-objects
// as returned in [irrd.Response.Tokens] for !r<prefix>,L queries against
// source RPKI.
func ParsePseudoObjectTokens(tokens []string) ([]VRP, int) {

	var (
		vrps      []VRP
		malformed int
		cur       rpslStanza
	)

	flush := func() {

		if !cur.started {
			return
		}

		if v, ok := cur.toVRP(); ok {
			vrps = append(vrps, v)
		} else {
			malformed++
		}

		cur = rpslStanza{}
	}

	for len(tokens) > 0 {
		tok := tokens[0]
		tokens = tokens[1:]
		if !strings.HasSuffix(tok, ":") {
			continue
		}

		key := strings.ToLower(strings.TrimSuffix(tok, ":"))
		if len(tokens) == 0 {
			switch key {
			case rpslKeyRoute, rpslKeyRoute6, "origin", "max-length":
				malformed++
			}

			break
		}

		v := tokens[0]
		if (key == rpslKeyRoute || key == rpslKeyRoute6) && cur.started {
			flush()
		}

		if cur.applyField(key, v) {
			tokens = tokens[1:]
		}
	}

	flush()
	return vrps, malformed
}

// LoadFromIRRd loads the RPKI pseudo-objects that cover prefixes from IRRd
// source "RPKI". It sends one !r<prefix>,L query per distinct prefix, and
// IRRd 4 answers each with the full route and route6 objects (max-length
// included) whose prefix covers it. A "key not found" or empty reply means no
// ROA covers that prefix. Any other reply fails the load, since a table with
// gaps would make routes look NotFound when they are Invalid.
func LoadFromIRRd(
	ctx context.Context,
	querier irrd.Querier,
	options IRRdOptions,
) (*Table, error) {

	backend, addr, prefixes := options.Backend, options.Addr, options.Prefixes
	now := time.Now().UTC()
	meta := Metadata{
		LoadedAt: now,
		Source:   "IRRd:RPKI", CoveringOnly: true,
	}

	if querier == nil && len(prefixes) > 0 {
		return nil, fmt.Errorf("load RPKI without a querier: %w", irrd.ErrMalformedReply)
	}

	if len(prefixes) == 0 {
		return NewTable(nil, &meta), nil
	}

	uniqueInputs := deduplicatePrefixes(prefixes)
	cmds := make([]string, len(uniqueInputs))
	for i, p := range uniqueInputs {
		cmds[i] = "!r" + p.String() + ",L"
	}

	ctx = irrd.WithWorkBudget(ctx)
	var vrps []VRP
	request := &irrd.BatchRequest{Backend: backend, Addr: addr, Sources: []string{"RPKI"}, Commands: cmds}
	err := irrd.QueryChunks(ctx, querier, request, func(i int, resp irrd.Response) error {

		switch resp.Code {
		case 'A':
			parsed, parseErr := parseCoveringRecords(resp.Tokens, uniqueInputs[i])
			if parseErr != nil {
				return parseErr
			}

			if err := irrd.ChargeRoutes(ctx, len(parsed)); err != nil {
				return err
			}

			vrps = append(vrps, parsed...)

		case 'C', 'D':
			// No ROA covers this prefix.

		default:
			return fmt.Errorf("load RPKI from IRRd: %w", resp.Err(cmds[i]))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return NewTable(vrps, &meta), nil
}

func deduplicatePrefixes(in []netip.Prefix) []netip.Prefix {

	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() {
			out = append(out, p.Masked())
		}
	}

	slices.SortFunc(out, func(first, second netip.Prefix) int {

		if first.Addr().Is6() != second.Addr().Is6() {
			if !first.Addr().Is6() {
				return -1
			}

			return 1
		}

		if c := first.Addr().Compare(second.Addr()); c != 0 {
			return c
		}

		return first.Bits() - second.Bits()
	})

	return slices.Compact(out)
}

func parseCoveringRecords(tokens []string, prefix netip.Prefix) ([]VRP, error) {

	parsed, bad := ParsePseudoObjectTokens(tokens)
	if bad != 0 || len(parsed) == 0 {
		return nil, fmt.Errorf("load RPKI from IRRd for %s: %w", prefix, irrd.ErrMalformedReply)
	}

	for _, record := range parsed {
		if record.Prefix.Bits() > prefix.Bits() || !record.Prefix.Contains(prefix.Addr()) {
			return nil, fmt.Errorf("non-covering RPKI object for %s: %w", prefix, irrd.ErrMalformedReply)
		}
	}

	return parsed, nil
}
