package rpki

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/jonreyna/bgpsieve/internal/ctxfile"
)

// SLURM represents an RFC 8416 Simplified Local Internet Number Resource
// Management document containing local VRP filters and assertions.
type SLURM struct {
	// PrefixFilters lists RFC 8416 validationOutputFilters.prefixFilters entries.
	PrefixFilters []SLURMPrefixFilter
	// PrefixAssertions lists RFC 8416 locallyAddedAssertions.prefixAssertions entries.
	PrefixAssertions []VRP
}

// SLURMPrefixFilter represents a single RFC 8416 prefixFilter rule.
// At least one of HasPrefix or HasASN is true; when both are true, both must
// match for a VRP to be filtered out.
type SLURMPrefixFilter struct {
	// Prefix filters VRPs equal to or more-specific than Prefix when HasPrefix is true.
	Prefix netip.Prefix
	// HasPrefix reports whether Prefix was specified in the filter.
	HasPrefix bool
	// ASN filters VRPs matching ASN when HasASN is true.
	ASN uint32
	// HasASN reports whether ASN was specified in the filter.
	HasASN bool
	// Comment is the optional human-readable RFC 8416 comment field.
	Comment string
}

type rawSLURMDoc struct {
	SLURMVersion            int                      `json:"slurmVersion"`
	ValidationOutputFilters rawSLURMValidationFilter `json:"validationOutputFilters"`
	LocallyAddedAssertions  rawSLURMAddedAssertions  `json:"locallyAddedAssertions"`
}

type rawSLURMValidationFilter struct {
	PrefixFilters []rawSLURMPrefixFilter `json:"prefixFilters"`
	// BGPsecFilters is accepted so RFC 8416 documents parse, and ignored,
	// since route origin validation has no use for it.
	BGPsecFilters []json.RawMessage `json:"bgpsecFilters"`
}

type rawSLURMPrefixFilter struct {
	Prefix  string          `json:"prefix"`
	ASN     json.RawMessage `json:"asn"`
	Comment string          `json:"comment"`
}

type rawSLURMAddedAssertions struct {
	PrefixAssertions []rawSLURMPrefixAssertion `json:"prefixAssertions"`
	// BGPsecAssertions is accepted so RFC 8416 documents parse, and ignored,
	// since route origin validation has no use for it.
	BGPsecAssertions []json.RawMessage `json:"bgpsecAssertions"`
}

type rawSLURMPrefixAssertion struct {
	ASN             json.RawMessage `json:"asn"`
	Prefix          string          `json:"prefix"`
	MaxPrefixLength *int            `json:"maxPrefixLength"`
	Comment         string          `json:"comment"`
}

// LoadSLURMFile opens and parses an RFC 8416 SLURM JSON file from path.
// Reading stops with ctx's error when ctx ends.
func LoadSLURMFile(ctx context.Context, path string, maxBytes int64) (*SLURM, error) {

	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	data, _, err := ctxfile.ReadFile(ctx, path, maxBytes, nil)
	if err != nil {
		return nil, fmt.Errorf("read SLURM file %q: %w", path, err)
	}

	return LoadSLURM(bytes.NewReader(data), maxBytes)
}

// LoadSLURM parses an RFC 8416 SLURM JSON document from r. A member RFC 8416
// doesn't define is an error, so a misspelled filter or assertion fails the
// load instead of being dropped without a word.
func LoadSLURM(r io.Reader, maxBytes int64) (*SLURM, error) {

	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	rawBytes, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read SLURM payload: %w", err)
	}

	if int64(len(rawBytes)) > maxBytes {
		return nil, fmt.Errorf("%w: SLURM payload exceeds %d bytes", ErrPayloadTooLarge, maxBytes)
	}

	var doc rawSLURMDoc
	dec := json.NewDecoder(bytes.NewReader(rawBytes))
	dec.DisallowUnknownFields()
	if decodeErr := dec.Decode(&doc); decodeErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSLURM, decodeErr)
	}

	if _, tokenErr := dec.Token(); !errors.Is(tokenErr, io.EOF) {
		return nil, fmt.Errorf("%w: data after the SLURM document", ErrInvalidSLURM)
	}

	if doc.SLURMVersion != 1 {
		return nil, fmt.Errorf("%w: unsupported slurmVersion %d (expected 1)", ErrInvalidSLURM, doc.SLURMVersion)
	}

	filters, err := parseSLURMFilters(doc.ValidationOutputFilters.PrefixFilters)
	if err != nil {
		return nil, err
	}

	assertions, err := parseSLURMAssertions(doc.LocallyAddedAssertions.PrefixAssertions)
	if err != nil {
		return nil, err
	}

	return &SLURM{
		PrefixFilters:    filters,
		PrefixAssertions: assertions,
	}, nil
}

func parseSLURMFilters(raw []rawSLURMPrefixFilter) ([]SLURMPrefixFilter, error) {

	out := make([]SLURMPrefixFilter, 0, len(raw))
	for i, f := range raw {
		var item SLURMPrefixFilter
		item.Comment = f.Comment

		if pStr := strings.TrimSpace(f.Prefix); pStr != "" {
			p, err := netip.ParsePrefix(pStr)
			if err != nil {
				return nil, fmt.Errorf("%w: prefixFilters[%d]: invalid prefix %q", ErrInvalidSLURM, i, pStr)
			}

			item.Prefix = p.Masked()
			item.HasPrefix = true
		}

		if rawASN := strings.TrimSpace(string(f.ASN)); rawASN != "" && rawASN != "null" {
			a, ok := parseFlexibleASN(f.ASN)
			if !ok {
				return nil, fmt.Errorf("%w: prefixFilters[%d]: invalid asn %s", ErrInvalidSLURM, i, rawASN)
			}

			item.ASN = a
			item.HasASN = true
		}

		if !item.HasPrefix && !item.HasASN {
			return nil, fmt.Errorf("%w: prefixFilters[%d]: must specify prefix, asn, or both", ErrInvalidSLURM, i)
		}

		out = append(out, item)
	}

	return out, nil
}

func parseSLURMAssertions(raw []rawSLURMPrefixAssertion) ([]VRP, error) {

	out := make([]VRP, 0, len(raw))
	for i, a := range raw {
		asnVal, ok := parseFlexibleASN(a.ASN)
		if !ok {
			return nil, fmt.Errorf("%w: prefixAssertions[%d]: invalid asn", ErrInvalidSLURM, i)
		}

		p, err := netip.ParsePrefix(strings.TrimSpace(a.Prefix))
		if err != nil {
			return nil, fmt.Errorf("%w: prefixAssertions[%d]: invalid prefix %q", ErrInvalidSLURM, i, a.Prefix)
		}

		ml := uint8(p.Bits()) //nolint:gosec // Prefix Bits is 0..128.
		if a.MaxPrefixLength != nil {
			familyMax := 32
			if p.Addr().Is6() {
				familyMax = 128
			}

			switch n := *a.MaxPrefixLength; {
			case n < p.Bits():
				return nil, fmt.Errorf("%w: prefixAssertions[%d]: maxPrefixLength %d is shorter than prefix %s", ErrInvalidSLURM, i, n, p)

			case n > familyMax:
				return nil, fmt.Errorf("%w: prefixAssertions[%d]: maxPrefixLength %d exceeds %d for prefix %s", ErrInvalidSLURM, i, n, familyMax, p)

			default:
				ml = uint8(n) //nolint:gosec // n is checked to be 0..128.
			}
		}

		v, valid := (VRP{Prefix: p, MaxLength: ml, ASN: asnVal, TA: "slurm"}).Normalize()
		if !valid {
			return nil, fmt.Errorf("%w: prefixAssertions[%d]: invalid prefix %s", ErrInvalidSLURM, i, p)
		}

		out = append(out, v)
	}

	return out, nil
}

// Matches reports whether f matches v under RFC 8416 Section 3.3.1.
func (f SLURMPrefixFilter) Matches(v VRP) bool {

	if f.HasASN && v.ASN != f.ASN {
		return false
	}

	if f.HasPrefix {
		if f.Prefix.Addr().Is6() != v.Prefix.Addr().Is6() {
			return false
		}

		if f.Prefix.Bits() > v.Prefix.Bits() || !f.Prefix.Contains(v.Prefix.Addr()) {
			return false
		}
	}

	return f.HasASN || f.HasPrefix
}

// ApplySLURM applies s's prefixFilters and prefixAssertions to t and returns a
// new immutable [*Table]. Filters are applied before assertions per RFC 8416.
// An assertion for a prefix, maxLength and ASN the table already holds, or
// that repeats an earlier assertion, adds nothing and isn't counted in
// [Metadata.SLURMAdded].
func ApplySLURM(t *Table, s *SLURM) *Table {

	if s == nil {
		return t
	}

	var (
		base []VRP
		meta Metadata
	)

	if t != nil {
		base = t.All()
		meta = t.Metadata()
	}

	type vrpKey struct {
		prefix    netip.Prefix
		maxLength uint8
		asn       uint32
	}

	held := make(map[vrpKey]struct{}, len(base)+len(s.PrefixAssertions))
	filtered := make([]VRP, 0, len(base)+len(s.PrefixAssertions))
	for _, v := range base {
		if matchesAnySLURMFilter(s.PrefixFilters, v) {
			meta.SLURMFiltered++
			continue
		}

		held[vrpKey{v.Prefix, v.MaxLength, v.ASN}] = struct{}{}
		filtered = append(filtered, v)
	}

	for _, a := range s.PrefixAssertions {
		k := vrpKey{a.Prefix, a.MaxLength, a.ASN}
		if _, dup := held[k]; dup {
			continue
		}

		held[k] = struct{}{}
		filtered = append(filtered, a)
		meta.SLURMAdded++
	}

	return NewTable(filtered, &meta)
}

func matchesAnySLURMFilter(filters []SLURMPrefixFilter, v VRP) bool {

	for _, f := range filters {
		if f.Matches(v) {
			return true
		}
	}

	return false
}
