package rpki

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jonreyna/bgpsieve/asn"

	"github.com/jonreyna/bgpsieve/internal/ctxfile"
)

// LoadFile opens path, parses validator VRP JSON (rpki-client -j, Routinator
// json/jsonext, or RIPE validator format), uses the file's modification time
// as a fallback timestamp when the JSON omits metadata timestamps, and checks
// freshness against opts.MaxAge. Reading stops with ctx's error when ctx ends.
func LoadFile(ctx context.Context, path string, opts *LoadOptions) (*Table, error) {

	options := normalizeLoadOptions(opts)
	data, info, err := ctxfile.ReadFile(ctx, path, options.MaxBytes, nil)
	if err != nil {
		return nil, fmt.Errorf("read VRP file %q: %w", path, err)
	}

	if options.Source == "" {
		options.Source = path
	}

	if options.FallbackTimestamp.IsZero() {
		options.FallbackTimestamp = info.ModTime().UTC()
	}

	return LoadJSON(bytes.NewReader(data), &options)
}

// LoadJSON parses validator VRP JSON from r into an immutable [*Table].
// It accepts rpki-client -j, Routinator json and jsonext, and legacy RIPE
// validator JSON, accepting ASN fields as either integers (13335) or strings
// ("AS13335" / "13335") and defaulting missing maxLength to the prefix length.
// A document with no valid VRP is rejected with [ErrInvalidVRP], since an
// empty table would leave every route NotFound.
func LoadJSON(r io.Reader, opts *LoadOptions) (*Table, error) {

	options := normalizeLoadOptions(opts)

	rawBytes, err := io.ReadAll(io.LimitReader(r, options.MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read VRP payload: %w", err)
	}

	if int64(len(rawBytes)) > options.MaxBytes {
		return nil, fmt.Errorf("%w: VRP payload exceeds %d bytes", ErrPayloadTooLarge, options.MaxBytes)
	}

	var doc rawVRPDocument
	if err := json.Unmarshal(rawBytes, &doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidVRP, err)
	}

	if doc.ROAs == nil {
		return nil, fmt.Errorf("%w: missing \"roas\" array", ErrInvalidVRP)
	}

	if len(doc.ROAs) > options.MaxVRPs {
		return nil, fmt.Errorf("%w: %d entries exceeds limit %d", ErrTooManyVRPs, len(doc.ROAs), options.MaxVRPs)
	}

	vrps := make([]VRP, 0, len(doc.ROAs))
	malformed := 0
	for _, entry := range doc.ROAs {
		value, ok := decodeROAEntry(entry)
		if !ok {
			malformed++
			continue
		}

		vrps = append(vrps, value)
	}

	if len(vrps) == 0 {
		return nil, fmt.Errorf("%w: no valid VRPs among %d entries", ErrInvalidVRP, len(doc.ROAs))
	}

	meta := Metadata{
		GeneratedAt: parseDocumentTimestamp(doc.Metadata),
		ModifiedAt:  options.FallbackTimestamp.UTC(),
		LoadedAt:    options.Now().UTC(),
		Source:      options.Source,
		Malformed:   malformed,
	}

	table := NewTable(vrps, &meta)
	if options.MaxAge > 0 {
		if err := table.CheckFreshness(options.Now().UTC(), options.MaxAge); err != nil {
			return nil, err
		}
	}

	return table, nil
}

func decodeROAEntry(entry rawROAEntry) (VRP, bool) {

	asnVal, ok := parseFlexibleASN(entry.ASN)
	if !ok {
		return VRP{}, false
	}

	prefix, err := netip.ParsePrefix(strings.TrimSpace(entry.Prefix))
	if err != nil {
		return VRP{}, false
	}

	var maxLen uint8
	if entry.MaxLength != nil {
		if *entry.MaxLength < 0 || *entry.MaxLength > 128 {
			return VRP{}, false
		}

		// Explicitly distinguish explicit maxLength == 0 on a non-/0 prefix as malformed.
		if *entry.MaxLength == 0 && prefix.Bits() > 0 {
			return VRP{}, false
		}

		maxLen = uint8(*entry.MaxLength)
	}

	value := VRP{
		Prefix:    prefix,
		MaxLength: maxLen,
		ASN:       asnVal,
		TA:        strings.TrimSpace(entry.TA),
	}

	return value.Normalize()
}

const jsonNull = "null"

func parseFlexibleASN(raw json.RawMessage) (asn.ASN, bool) {

	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == jsonNull {
		return 0, false
	}

	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, false
		}

		return parseASNString(s)
	}

	v, err := strconv.ParseUint(trimmed, 10, 32)
	if err != nil {
		return 0, false
	}

	return asn.ASN(v), true
}

func parseASNString(raw string) (asn.ASN, bool) {

	input := strings.TrimSpace(raw)
	if len(input) >= 2 && (input[0] == 'A' || input[0] == 'a') && (input[1] == 'S' || input[1] == 's') {
		input = input[2:]
	}

	if input == "" {
		return 0, false
	}

	v, err := strconv.ParseUint(input, 10, 32)
	if err != nil {
		return 0, false
	}

	return asn.ASN(v), true
}

func parseDocumentTimestamp(meta *rawVRPMetadata) time.Time {

	if meta == nil {
		return time.Time{}
	}

	for _, candidate := range []string{meta.GeneratedTime, meta.BuildTime} {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}

		if t, err := time.Parse(time.RFC3339, candidate); err == nil {
			return t.UTC()
		}
	}

	raw := strings.TrimSpace(string(meta.Generated))
	if raw == "" || raw == jsonNull {
		return time.Time{}
	}

	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(meta.Generated, &s); err == nil {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
				return t.UTC()
			}
		}

		return time.Time{}
	}

	if sec, err := strconv.ParseInt(raw, 10, 64); err == nil && sec > 0 {
		return time.Unix(sec, 0).UTC()
	}

	return time.Time{}
}
