package httpapi

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/radix"
)

const (
	rawSnapshotFormatVersion = 2
	defaultMaxSnapshotBytes  = 16 << 20 // 16 MiB decompressed cap
)

// OriginSnapshot is the JSON-serializable origin record for a single prefix
// stored inside [RawSnapshot].
type OriginSnapshot struct {
	// Prefix is the canonical CIDR prefix.
	Prefix netip.Prefix `json:"prefix"`
	// ASNs holds sorted numeric origin ASNs for Prefix.
	ASNs []uint32 `json:"asns,omitempty"`
	// Unknown reports whether Prefix was also seen without a known origin ASN.
	Unknown bool `json:"unknown,omitempty"`
	// Sources holds sorted provenance labels for Prefix.
	Sources []string `json:"sources,omitempty"`
}

// RawSnapshot is the JSON-serializable persistence form of a [CachedExpansion]
// stored as a gzipped blob in external cold-start caches such as [GCSCache].
type RawSnapshot struct {
	// Version identifies the snapshot schema version for forward compatibility.
	Version int `json:"version"`
	// Revision is the deterministic content digest used for HTTP ETag derivation.
	Revision string `json:"revision"`
	// StoredAt is the UTC timestamp when the expansion was originally cached.
	StoredAt time.Time `json:"stored_at"`
	// ExpiresAt is the timestamp after which the entry is no longer fresh.
	ExpiresAt time.Time `json:"expires_at"`
	// StaleUntil is the timestamp until which the entry may be served stale.
	StaleUntil time.Time `json:"stale_until"`
	// Backend is the logical IRRd backend name that produced this expansion.
	Backend string `json:"backend"`
	// Objects stores normalized uppercase IRR object identifiers.
	Objects []string `json:"objects,omitempty"`
	// HasV4 records whether the original raw expansion carried an IPv4 tree.
	HasV4 bool `json:"has_v4,omitempty"`
	// HasV6 records whether the original raw expansion carried an IPv6 tree.
	HasV6 bool `json:"has_v6,omitempty"`
	// V4 holds all raw IPv4 prefixes present in the expansion.
	V4 []netip.Prefix `json:"v4,omitempty"`
	// V6 holds all raw IPv6 prefixes present in the expansion.
	V6 []netip.Prefix `json:"v6,omitempty"`
	// ASNs holds all sorted numeric ASNs present in the expansion.
	ASNs []uint32 `json:"asns,omitempty"`
	// IRRdQueries is the total count of IRRd commands issued during expansion.
	IRRdQueries int `json:"irrd_queries,omitempty"`
	// IRRdDuration is the cumulative upstream IRRd wait duration.
	IRRdDuration time.Duration `json:"irrd_duration,omitempty"`
	// BFSWaves is the count of client-side BFS expansion waves executed.
	BFSWaves int `json:"bfs_waves,omitempty"`
	// StoplistSkipped is the count of objects skipped via Stoplist.
	StoplistSkipped int `json:"stoplist_skipped,omitempty"`
	// PrunedASNs is the count of ASNs pruned via ValidateASNs.
	PrunedASNs int `json:"pruned_asns,omitempty"`
	// SourcePins is the count of SOURCE::OBJECT root pins processed.
	SourcePins int `json:"source_pins,omitempty"`
	// MissingObjects lists root IRR objects for which IRRd returned not-found.
	MissingObjects []string `json:"missing_objects,omitempty"`
	// Origins stores per-prefix originating ASNs and provenance sources.
	Origins []OriginSnapshot `json:"origins,omitempty"`
}

// SnapshotFromCached converts a [*CachedExpansion] into a serializable [*RawSnapshot].
func SnapshotFromCached(entry *CachedExpansion) *RawSnapshot {

	if entry == nil {
		return nil
	}

	snap := &RawSnapshot{
		Version:    rawSnapshotFormatVersion,
		Revision:   entry.Revision,
		StoredAt:   entry.StoredAt,
		ExpiresAt:  entry.ExpiresAt,
		StaleUntil: entry.StaleUntil,
		Backend:    entry.Backend,
		Objects:    append([]string(nil), entry.Objects...),
	}

	if entry.Raw == nil {
		return snap
	}

	snap.IRRdQueries = entry.Raw.IRRdQueries
	snap.IRRdDuration = entry.Raw.IRRdDuration
	snap.BFSWaves = entry.Raw.BFSWaves
	snap.StoplistSkipped = entry.Raw.StoplistSkipped
	snap.PrunedASNs = entry.Raw.PrunedASNs
	snap.SourcePins = entry.Raw.SourcePins
	snap.MissingObjects = append([]string(nil), entry.Raw.MissingObjects...)

	if entry.Raw.V4 != nil {
		snap.HasV4 = true
		snap.V4 = make([]netip.Prefix, 0, entry.Raw.V4.Len())
		for e := range entry.Raw.V4.Entries() {
			snap.V4 = append(snap.V4, e.Prefix)
		}
	}

	if entry.Raw.V6 != nil {
		snap.HasV6 = true
		snap.V6 = make([]netip.Prefix, 0, entry.Raw.V6.Len())
		for e := range entry.Raw.V6.Entries() {
			snap.V6 = append(snap.V6, e.Prefix)
		}
	}

	if entry.Raw.ASNs != nil {
		snap.ASNs = make([]uint32, 0, entry.Raw.ASNs.Len())
		for a := range entry.Raw.ASNs.All() {
			snap.ASNs = append(snap.ASNs, uint32(a))
		}
	}

	snap.Origins = snapshotOrigins(entry.Raw.Origins)
	return snap
}

func snapshotOrigins(origins *expander.OriginIndex) []OriginSnapshot {

	if origins == nil || origins.Len() == 0 {
		return nil
	}

	out := make([]OriginSnapshot, 0, origins.Len())
	for p, info := range origins.All() {
		os := OriginSnapshot{
			Prefix:  p,
			Unknown: info.Unknown,
			Sources: append([]string(nil), info.Sources...),
		}

		if len(info.ASNs) > 0 {
			os.ASNs = make([]uint32, len(info.ASNs))
			for i, a := range info.ASNs {
				os.ASNs[i] = uint32(a)
			}
		}

		out = append(out, os)
	}

	return out
}

// ToCachedExpansion reconstructs an immutable [*CachedExpansion] with freshly
// built [radix.Tree] and [asn.Set] structures from the snapshot.
func (s *RawSnapshot) ToCachedExpansion() *CachedExpansion {

	if s == nil {
		return nil
	}

	var v4 *radix.Tree
	if s.HasV4 || len(s.V4) > 0 {
		v4 = radix.NewTree(false)
		for _, p := range s.V4 {
			if p.IsValid() {
				v4.Insert(p)
			}
		}
	}

	var v6 *radix.Tree
	if s.HasV6 || len(s.V6) > 0 {
		v6 = radix.NewTree(true)
		for _, p := range s.V6 {
			if p.IsValid() {
				v6.Insert(p)
			}
		}
	}

	asns := asn.NewSet()
	for _, a := range s.ASNs {
		asns.Add(asn.ASN(a))
	}

	raw := &bgpsieve.RawResult{
		V4:              v4,
		V6:              v6,
		ASNs:            asns,
		Origins:         restoreOrigins(s.Origins),
		IRRdQueries:     s.IRRdQueries,
		IRRdDuration:    s.IRRdDuration,
		BFSWaves:        s.BFSWaves,
		StoplistSkipped: s.StoplistSkipped,
		PrunedASNs:      s.PrunedASNs,
		SourcePins:      s.SourcePins,
		MissingObjects:  append([]string(nil), s.MissingObjects...),
	}

	rev := computeRawRevision(raw)
	if s.Revision != "" && s.Revision != rev {
		// Recomputed content digest takes precedence over untrusted persisted revision.
		rev = computeRawRevision(raw)
	}

	return &CachedExpansion{
		Raw:        raw,
		Revision:   rev,
		StoredAt:   s.StoredAt,
		ExpiresAt:  s.ExpiresAt,
		StaleUntil: s.StaleUntil,
		Backend:    s.Backend,
		Objects:    append([]string(nil), s.Objects...),
	}
}

func restoreOrigins(list []OriginSnapshot) *expander.OriginIndex {

	origins := expander.NewOriginIndex()
	for _, os := range list {
		if !os.Prefix.IsValid() {
			continue
		}

		for _, a := range os.ASNs {
			origins.AddOrigin(os.Prefix, asn.ASN(a), "")
		}

		if os.Unknown {
			origins.MarkUnknown(os.Prefix, "")
		}

		for _, src := range os.Sources {
			if os.Unknown {
				origins.MarkUnknown(os.Prefix, src)
			} else if len(os.ASNs) > 0 {
				origins.AddOrigin(os.Prefix, asn.ASN(os.ASNs[0]), src)
			}
		}
	}

	return origins
}

// MarshalGzip encodes the snapshot as a gzip-compressed JSON blob.
func (s *RawSnapshot) MarshalGzip() ([]byte, error) {
	return s.MarshalGzipBounded(defaultMaxSnapshotBytes)
}

// MarshalGzipBounded encodes the snapshot as gzip-compressed JSON while
// rejecting snapshots whose uncompressed JSON exceeds maxBytes.
func (s *RawSnapshot) MarshalGzipBounded(maxBytes int64) ([]byte, error) {

	if s == nil {
		return nil, errors.New("nil raw snapshot")
	}

	if maxBytes <= 0 {
		maxBytes = defaultMaxSnapshotBytes
	}

	rawJSON, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("encode snapshot json: %w", err)
	}

	if int64(len(rawJSON)) > maxBytes {
		return nil, fmt.Errorf("snapshot json exceeds %d byte limit", maxBytes)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(rawJSON); err != nil {
		closeIgnore(gz)
		return nil, fmt.Errorf("compress snapshot json: %w", err)
	}

	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("close snapshot gzip writer: %w", err)
	}

	return buf.Bytes(), nil
}

// UnmarshalGzipSnapshot decodes a gzip-compressed JSON blob into a [*RawSnapshot],
// enforcing maxBytes as a decompressed size ceiling to guard against gzip bombs.
func UnmarshalGzipSnapshot(data []byte, maxBytes int64) (*RawSnapshot, error) {

	if maxBytes <= 0 {
		maxBytes = defaultMaxSnapshotBytes
	}

	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open snapshot gzip reader: %w", err)
	}

	defer closeIgnore(gz)

	limited := io.LimitReader(gz, maxBytes+1)
	rawJSON, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("decompress snapshot: %w", err)
	}

	if int64(len(rawJSON)) > maxBytes {
		return nil, fmt.Errorf("decompressed snapshot exceeds %d byte limit", maxBytes)
	}

	var snap RawSnapshot
	if err := json.Unmarshal(rawJSON, &snap); err != nil {
		return nil, fmt.Errorf("unmarshal snapshot json: %w", err)
	}

	if snap.Version != rawSnapshotFormatVersion {
		return nil, fmt.Errorf("unsupported snapshot version %d", snap.Version)
	}

	return &snap, nil
}
