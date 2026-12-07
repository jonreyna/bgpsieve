package rpki

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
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

		k := strings.ToLower(strings.TrimSpace(key))
		v := strings.TrimSpace(val)

		// Starting a new route/route6 attribute begins a fresh stanza even
		// when blank lines were omitted.
		if (k == "route" || k == "route6") && cur.started {
			flush()
		}

		cur.applyField(k, v)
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

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if !strings.HasSuffix(tok, ":") || i+1 >= len(tokens) {
			continue
		}

		k := strings.ToLower(strings.TrimSuffix(tok, ":"))
		v := tokens[i+1]
		if (k == "route" || k == "route6") && cur.started {
			flush()
		}

		if cur.applyField(k, v) {
			i++
		}
	}

	flush()
	return vrps, malformed
}

type rpslStanza struct {
	started   bool
	prefix    string
	origin    string
	maxLength string
	hasMaxLen bool
}

func (s *rpslStanza) applyField(key, val string) bool {

	switch key {
	case "route", "route6":
		s.started = true
		s.prefix = val
		return true

	case "origin":
		s.started = true
		s.origin = val
		return true

	case "max-length":
		s.started = true
		s.maxLength = val
		s.hasMaxLen = true
		return true

	default:
		return false
	}
}

func (s *rpslStanza) toVRP() (VRP, bool) {

	p, err := netip.ParsePrefix(strings.TrimSpace(s.prefix))
	if err != nil {
		return VRP{}, false
	}

	asnVal, ok := parseASNString(s.origin)
	if !ok {
		return VRP{}, false
	}

	var maxLen uint8
	if s.hasMaxLen {
		parsed, parseErr := strconv.Atoi(strings.TrimSpace(s.maxLength))
		if parseErr != nil || parsed < 0 || parsed > 128 || (parsed == 0 && p.Bits() > 0) {
			return VRP{}, false
		}

		maxLen = uint8(parsed)
	}

	return (VRP{
		Prefix:    p,
		MaxLength: maxLen,
		ASN:       asnVal,
		TA:        "RPKI",
	}).Normalize()
}

// LoadFromIRRd loads the RPKI pseudo-objects that cover prefixes from IRRd
// source "RPKI". It sends one !r<prefix>,L query per distinct prefix, and
// IRRd 4 answers each with the full route and route6 objects (max-length
// included) whose prefix covers it. A "key not found" or empty reply means no
// ROA covers that prefix. Any other reply fails the load, since a table with
// gaps would make routes look NotFound when they are Invalid.
func LoadFromIRRd(ctx context.Context, q irrd.Querier, backend, addr string, prefixes []netip.Prefix) (*Table, error) {

	now := time.Now().UTC()
	meta := Metadata{
		LoadedAt: now,
		Source:   "IRRd:RPKI",
	}

	if q == nil || len(prefixes) == 0 {
		return NewTable(nil, &meta), nil
	}

	uniqueInputs := deduplicatePrefixes(prefixes)
	cmds := make([]string, len(uniqueInputs))
	for i, p := range uniqueInputs {
		cmds[i] = "!r" + p.String() + ",L"
	}

	resps, err := q.QueryBatch(ctx, &irrd.BatchRequest{
		Backend:  backend,
		Addr:     addr,
		Sources:  []string{"RPKI"},
		Commands: cmds,
	})
	if err != nil {
		return nil, err
	}

	if len(resps) != len(cmds) {
		return nil, fmt.Errorf("load RPKI from IRRd: %d replies for %d queries: %w", len(resps), len(cmds), irrd.ErrMalformedReply)
	}

	var vrps []VRP
	for i, resp := range resps {
		switch resp.Code {
		case 'A':
			parsed, bad := ParsePseudoObjectTokens(resp.Tokens)
			vrps = append(vrps, parsed...)
			meta.Malformed += bad

		case 'C', 'D':
			// No ROA covers this prefix.

		default:
			return nil, fmt.Errorf("load RPKI from IRRd: %w", resp.Err(cmds[i]))
		}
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

	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if a.Addr().Is6() != b.Addr().Is6() {
			if !a.Addr().Is6() {
				return -1
			}

			return 1
		}

		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}

		return a.Bits() - b.Bits()
	})

	return slices.Compact(out)
}
