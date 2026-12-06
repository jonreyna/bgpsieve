package rpki

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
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
}

type rawSLURMPrefixFilter struct {
	Prefix  string          `json:"prefix"`
	ASN     json.RawMessage `json:"asn"`
	Comment string          `json:"comment"`
}

type rawSLURMAddedAssertions struct {
	PrefixAssertions []rawSLURMPrefixAssertion `json:"prefixAssertions"`
}

type rawSLURMPrefixAssertion struct {
	ASN             json.RawMessage `json:"asn"`
	Prefix          string          `json:"prefix"`
	MaxPrefixLength *int            `json:"maxPrefixLength"`
	Comment         string          `json:"comment"`
}

// LoadSLURMFile opens and parses an RFC 8416 SLURM JSON file from path.
func LoadSLURMFile(path string, maxBytes int64) (s *SLURM, err error) {

	f, err := os.Open(path) //nolint:gosec // User-specified SLURM file path.
	if err != nil {
		return nil, fmt.Errorf("open SLURM file %q: %w", path, err)
	}

	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close SLURM file %q: %w", path, closeErr)
		}
	}()

	return LoadSLURM(f, maxBytes)
}

// LoadSLURM parses an RFC 8416 SLURM JSON document from r.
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
	if unmarshalErr := json.Unmarshal(rawBytes, &doc); unmarshalErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSLURM, unmarshalErr)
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

		var ml uint8
		if a.MaxPrefixLength != nil {
			if *a.MaxPrefixLength < 0 || *a.MaxPrefixLength > 128 || (*a.MaxPrefixLength == 0 && p.Bits() > 0) {
				return nil, fmt.Errorf("%w: prefixAssertions[%d]: invalid maxPrefixLength %d", ErrInvalidSLURM, i, *a.MaxPrefixLength)
			}

			ml = uint8(*a.MaxPrefixLength)
		}

		v, valid := (VRP{Prefix: p, MaxLength: ml, ASN: asnVal, TA: "slurm"}).Normalize()
		if !valid {
			return nil, fmt.Errorf("%w: prefixAssertions[%d]: maxPrefixLength shorter than prefix length", ErrInvalidSLURM, i)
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

	filtered := make([]VRP, 0, len(base)+len(s.PrefixAssertions))
	for _, v := range base {
		if matchesAnySLURMFilter(s.PrefixFilters, v) {
			meta.SLURMFiltered++
			continue
		}

		filtered = append(filtered, v)
	}

	filtered = append(filtered, s.PrefixAssertions...)
	meta.SLURMAdded += len(s.PrefixAssertions)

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
