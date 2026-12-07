package rpki

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

type rawVRPDocument struct {
	Metadata *rawVRPMetadata `json:"metadata"`
	ROAs     []rawROAEntry   `json:"roas"`
}

type rawVRPMetadata struct {
	BuildTime     string          `json:"buildtime"`
	GeneratedTime string          `json:"generatedTime"`
	Generated     json.RawMessage `json:"generated"`
}

type rawROAEntry struct {
	ASN       json.RawMessage `json:"asn"`
	Prefix    string          `json:"prefix"`
	MaxLength *int            `json:"maxLength"`
	TA        string          `json:"ta"`
}

// LoadFile opens path, parses validator VRP JSON (rpki-client -j, Routinator
// json/jsonext, or RIPE validator format), uses the file's modification time
// as a fallback timestamp when the JSON omits metadata timestamps, and checks
// freshness against opts.MaxAge.
func LoadFile(path string, opts *LoadOptions) (tbl *Table, err error) {

	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat VRP file %q: %w", path, err)
	}

	f, err := os.Open(path) //nolint:gosec // User-specified VRP file path.
	if err != nil {
		return nil, fmt.Errorf("open VRP file %q: %w", path, err)
	}

	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close VRP file %q: %w", path, closeErr)
		}
	}()

	o := normalizeLoadOptions(opts)
	if o.Source == "" {
		o.Source = path
	}

	if o.FallbackTimestamp.IsZero() {
		o.FallbackTimestamp = info.ModTime().UTC()
	}

	return LoadJSON(f, &o)
}

// LoadJSON parses validator VRP JSON from r into an immutable [*Table].
// It accepts rpki-client -j, Routinator json and jsonext, and legacy RIPE
// validator JSON, accepting ASN fields as either integers (13335) or strings
// ("AS13335" / "13335") and defaulting missing maxLength to the prefix length.
// A document with no valid VRP is rejected with [ErrInvalidVRP], since an
// empty table would leave every route NotFound.
func LoadJSON(r io.Reader, opts *LoadOptions) (*Table, error) {

	o := normalizeLoadOptions(opts)

	rawBytes, err := io.ReadAll(io.LimitReader(r, o.MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read VRP payload: %w", err)
	}

	if int64(len(rawBytes)) > o.MaxBytes {
		return nil, fmt.Errorf("%w: VRP payload exceeds %d bytes", ErrPayloadTooLarge, o.MaxBytes)
	}

	var doc rawVRPDocument
	if err := json.Unmarshal(rawBytes, &doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidVRP, err)
	}

	if doc.ROAs == nil {
		return nil, fmt.Errorf("%w: missing \"roas\" array", ErrInvalidVRP)
	}

	if len(doc.ROAs) > o.MaxVRPs {
		return nil, fmt.Errorf("%w: %d entries exceeds limit %d", ErrTooManyVRPs, len(doc.ROAs), o.MaxVRPs)
	}

	vrps := make([]VRP, 0, len(doc.ROAs))
	malformed := 0
	for _, entry := range doc.ROAs {
		v, ok := decodeROAEntry(entry)
		if !ok {
			malformed++
			continue
		}

		vrps = append(vrps, v)
	}

	if len(vrps) == 0 {
		return nil, fmt.Errorf("%w: no valid VRPs among %d entries", ErrInvalidVRP, len(doc.ROAs))
	}

	meta := Metadata{
		GeneratedAt: parseDocumentTimestamp(doc.Metadata),
		ModifiedAt:  o.FallbackTimestamp.UTC(),
		LoadedAt:    o.Now().UTC(),
		Source:      o.Source,
		Malformed:   malformed,
	}

	table := NewTable(vrps, &meta)
	if o.MaxAge > 0 {
		if err := table.CheckFreshness(o.Now().UTC(), o.MaxAge); err != nil {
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

	p, err := netip.ParsePrefix(strings.TrimSpace(entry.Prefix))
	if err != nil {
		return VRP{}, false
	}

	var maxLen uint8
	if entry.MaxLength != nil {
		if *entry.MaxLength < 0 || *entry.MaxLength > 128 {
			return VRP{}, false
		}

		// Explicitly distinguish explicit maxLength == 0 on a non-/0 prefix as malformed.
		if *entry.MaxLength == 0 && p.Bits() > 0 {
			return VRP{}, false
		}

		maxLen = uint8(*entry.MaxLength)
	}

	v := VRP{
		Prefix:    p,
		MaxLength: maxLen,
		ASN:       asnVal,
		TA:        strings.TrimSpace(entry.TA),
	}

	return v.Normalize()
}

func parseFlexibleASN(raw json.RawMessage) (uint32, bool) {

	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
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

	return uint32(v), true
}

func parseASNString(raw string) (uint32, bool) {

	s := strings.TrimSpace(raw)
	if len(s) >= 2 && (s[0] == 'A' || s[0] == 'a') && (s[1] == 'S' || s[1] == 's') {
		s = s[2:]
	}

	if s == "" {
		return 0, false
	}

	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, false
	}

	return uint32(v), true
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
	if raw == "" || raw == "null" {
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
