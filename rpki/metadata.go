package rpki

import "time"

// Metadata describes provenance, freshness timestamps, and loader diagnostics
// for a [Table].
type Metadata struct {
	// GeneratedAt is the export timestamp declared by the validator JSON, if any.
	GeneratedAt time.Time
	// LoadedAt is the wall-clock timestamp (or file modification time) when the
	// dataset was loaded.
	LoadedAt time.Time
	// Source identifies where the dataset was loaded from (file path, URL, or "IRRd:RPKI").
	Source string
	// Malformed is the number of malformed VRP entries skipped during loading.
	Malformed int
	// SLURMFiltered is the number of VRPs removed by RFC 8416 prefixFilters.
	SLURMFiltered int
	// SLURMAdded is the number of VRPs added by RFC 8416 prefixAssertions.
	SLURMAdded int
}

// EffectiveTimestamp returns GeneratedAt when non-zero, otherwise LoadedAt.
func (m *Metadata) EffectiveTimestamp() time.Time {
	if m == nil {
		return time.Time{}
	}

	if !m.GeneratedAt.IsZero() {
		return m.GeneratedAt
	}

	return m.LoadedAt
}
