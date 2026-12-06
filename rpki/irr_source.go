package rpki

import (
	"context"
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
// as returned in [irrd.Response.Tokens] for !mroute,<prefix> / !mroute6,<prefix>
// queries against source RPKI.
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

// LoadFromIRRd fetches covering RPKI pseudo-objects (including max-length) from
// IRRd source "RPKI" for prefixes using !r<prefix>,L followed by !mroute / !mroute6.
func LoadFromIRRd(ctx context.Context, q irrd.Querier, backend, addr string, prefixes []netip.Prefix) (*Table, error) {

	now := time.Now().UTC()
	meta := Metadata{
		LoadedAt: now,
		Source:   "IRRd:RPKI",
	}

	if q == nil || len(prefixes) == 0 {
		return NewTable(nil, &meta), nil
	}

	// Step 1: discover all covering RPKI pseudo-object prefixes via !r<p>,L.
	uniqueInputs := deduplicatePrefixes(prefixes)
	coverCmds := make([]string, len(uniqueInputs))
	for i, p := range uniqueInputs {
		coverCmds[i] = "!r" + p.String() + ",L"
	}

	coverResps, err := q.QueryBatch(ctx, &irrd.BatchRequest{
		Backend:  backend,
		Addr:     addr,
		Sources:  []string{"RPKI"},
		Commands: coverCmds,
	})
	if err != nil {
		return nil, err
	}

	covering := collectCoveringPrefixes(coverResps)
	if len(covering) == 0 {
		return NewTable(nil, &meta), nil
	}

	// Step 2: fetch full RPSL route/route6 pseudo-objects (including max-length).
	objCmds := make([]string, len(covering))
	for i, p := range covering {
		if p.Addr().Is6() {
			objCmds[i] = "!mroute6," + p.String()
		} else {
			objCmds[i] = "!mroute," + p.String()
		}
	}

	objResps, err := q.QueryBatch(ctx, &irrd.BatchRequest{
		Backend:  backend,
		Addr:     addr,
		Sources:  []string{"RPKI"},
		Commands: objCmds,
	})
	if err != nil {
		return nil, err
	}

	var vrps []VRP
	for _, resp := range objResps {
		if resp.Code != 'A' {
			continue
		}

		parsed, bad := ParsePseudoObjectTokens(resp.Tokens)
		vrps = append(vrps, parsed...)
		meta.Malformed += bad
	}

	return NewTable(vrps, &meta), nil
}

func collectCoveringPrefixes(resps []irrd.Response) []netip.Prefix {

	var covering []netip.Prefix
	for _, resp := range resps {
		if resp.Code != 'A' {
			continue
		}

		for _, tok := range resp.Tokens {
			if p, parseErr := netip.ParsePrefix(strings.TrimSpace(tok)); parseErr == nil {
				covering = append(covering, p.Masked())
			}
		}
	}

	return deduplicatePrefixes(covering)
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
