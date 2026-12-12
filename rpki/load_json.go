package rpki

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jonreyna/bgpsieve/asn"
)

// LoadFile opens path, parses validator VRP JSON (rpki-client -j, Routinator
// json/jsonext, or RIPE validator format), uses the file's modification time
// as a fallback timestamp when the JSON omits metadata timestamps, and checks
// freshness against opts.MaxAge. Reading stops with ctx's error when ctx ends.
func LoadFile(ctx context.Context, path string, opts *LoadOptions) (*Table, error) {

	options := normalizeLoadOptions(opts)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := os.Open(path) //nolint:gosec // Operators supply the local validator file.
	if err != nil {
		return nil, fmt.Errorf("open validator export: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = file.Close() }) //nolint:errcheck,gosec // Interrupt reads.
	defer func() {
		if stop() {
			_ = file.Close() //nolint:errcheck,gosec // Read-only file.
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat validator export: %w", err)
	}
	if options.Source == "" {
		options.Source = path
	}

	if options.FallbackTimestamp.IsZero() {
		options.FallbackTimestamp = info.ModTime().UTC()
	}

	table, err := LoadJSON(file, &options)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return table, err
}

// LoadJSON parses validator VRP JSON from r into an immutable [*Table].
// It accepts rpki-client -j, Routinator json and jsonext, and legacy RIPE
// validator JSON, accepting ASN fields as either integers (13335) or strings
// ("AS13335" / "13335") and defaulting missing maxLength to the prefix length.
// A document with no valid VRP is rejected with [ErrInvalidVRP], since an
// empty table would leave every route NotFound.
func LoadJSON(r io.Reader, opts *LoadOptions) (*Table, error) {

	options := normalizeLoadOptions(opts)

	limited := &io.LimitedReader{R: r, N: options.MaxBytes + 1}
	doc, err := readDocument(json.NewDecoder(limited), options.MaxVRPs)
	if limited.N == 0 {
		return nil, fmt.Errorf("%w: VRP payload exceeds %d bytes", ErrPayloadTooLarge, options.MaxBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidVRP, err)
	}
	if len(doc.records) == 0 {
		return nil, fmt.Errorf("%w: no valid VRPs among %d entries", ErrInvalidVRP, doc.malformed)
	}
	meta := Metadata{
		GeneratedAt: parseDocumentTimestamp(doc.metadata),
		ModifiedAt:  options.FallbackTimestamp.UTC(),
		LoadedAt:    options.Now().UTC(),
		Source:      options.Source,
		Malformed:   doc.malformed,
	}

	table := indexRecords(doc.records, &meta)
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
