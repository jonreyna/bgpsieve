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

	"github.com/jonreyna/bgpsieve/asn"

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
func LoadSLURM(reader io.Reader, maxBytes int64) (*SLURM, error) {

	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	rawBytes, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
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
	for i, file := range raw {
		var item SLURMPrefixFilter
		item.Comment = file.Comment

		if pStr := strings.TrimSpace(file.Prefix); pStr != "" {
			p, err := netip.ParsePrefix(pStr)
			if err != nil {
				return nil, fmt.Errorf("%w: prefixFilters[%d]: invalid prefix %q", ErrInvalidSLURM, i, pStr)
			}

			item.Prefix = p.Masked()
			item.HasPrefix = true
		}

		if rawASN := strings.TrimSpace(string(file.ASN)); rawASN != "" && rawASN != jsonNull {
			a, ok := parseFlexibleASN(file.ASN)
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
	for i, first := range raw {
		asnVal, ok := parseFlexibleASN(first.ASN)
		if !ok {
			return nil, fmt.Errorf("%w: prefixAssertions[%d]: invalid asn", ErrInvalidSLURM, i)
		}

		prefix, err := netip.ParsePrefix(strings.TrimSpace(first.Prefix))
		if err != nil {
			return nil, fmt.Errorf("%w: prefixAssertions[%d]: invalid prefix %q", ErrInvalidSLURM, i, first.Prefix)
		}

		mlVal := uint8(prefix.Bits()) //nolint:gosec // Prefix Bits is 0..128.
		if first.MaxPrefixLength != nil {
			familyMax := 32
			if prefix.Addr().Is6() {
				familyMax = 128
			}

			switch count := *first.MaxPrefixLength; {
			case count < prefix.Bits():
				return nil, fmt.Errorf(
					"%w: prefixAssertions[%d]: maxPrefixLength %d is shorter than prefix %s",
					ErrInvalidSLURM, i, count, prefix,
				)

			case count > familyMax:
				return nil, fmt.Errorf(
					"%w: prefixAssertions[%d]: maxPrefixLength %d exceeds %d for prefix %s",
					ErrInvalidSLURM, i, count, familyMax, prefix,
				)

			default:
				mlVal = uint8(count) //nolint:gosec // n is checked to be 0..128.
			}
		}

		v, valid := (VRP{Prefix: prefix, MaxLength: mlVal, ASN: asnVal, TA: "slurm"}).Normalize()
		if !valid {
			return nil, fmt.Errorf("%w: prefixAssertions[%d]: invalid prefix %s", ErrInvalidSLURM, i, prefix)
		}

		out = append(out, v)
	}

	return out, nil
}

// ApplySLURM applies s's prefixFilters and prefixAssertions to t and returns a
// new immutable [*Table]. Filters are applied before assertions per RFC 8416.
// An assertion for a prefix, maxLength and ASN the table already holds, or
// that repeats an earlier assertion, adds nothing and isn't counted in
// [Metadata.SLURMAdded].
func ApplySLURM(table *Table, raw *SLURM) *Table {

	if raw == nil {
		return table
	}

	var (
		base []VRP
		meta Metadata
	)

	if table != nil {
		base = table.All()
		meta = table.Metadata()
	}

	type vrpKey struct {
		prefix    netip.Prefix
		maxLength uint8
		asn       asn.ASN
	}

	held := make(map[vrpKey]struct{}, len(base)+len(raw.PrefixAssertions))
	filtered := make([]VRP, 0, len(base)+len(raw.PrefixAssertions))
	for _, value := range base {
		if matchesAnySLURMFilter(raw.PrefixFilters, value) {
			meta.SLURMFiltered++
			continue
		}

		held[vrpKey{value.Prefix, value.MaxLength, value.ASN}] = struct{}{}
		filtered = append(filtered, value)
	}

	for _, first := range raw.PrefixAssertions {
		k := vrpKey{first.Prefix, first.MaxLength, first.ASN}
		if _, dup := held[k]; dup {
			continue
		}

		held[k] = struct{}{}
		filtered = append(filtered, first)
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
