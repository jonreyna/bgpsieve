package rpki

import "time"

// Metadata describes provenance, freshness timestamps, and loader diagnostics
// for a [Table].
type Metadata struct {
	// GeneratedAt is the export timestamp declared by the validator JSON, if any.
	GeneratedAt time.Time
	// ModifiedAt is the source's own modification time (a file's mtime or an
	// HTTP Last-Modified header), if any, used when GeneratedAt is zero.
	ModifiedAt time.Time
	// LoadedAt is the wall-clock time when the dataset was loaded. It says
	// nothing about how old the data is, so freshness checks ignore it.
	LoadedAt time.Time
	// Source identifies where the dataset was loaded from (file path, URL, or "IRRd:RPKI").
	Source string
	// CoveringOnly means the source supplied only records covering the
	// queried prefixes. Descendant coverage is insufficient for refinement.
	CoveringOnly bool
	// Malformed is the number of malformed VRP entries skipped during loading.
	Malformed int
	// SLURMFiltered is the number of VRPs removed by RFC 8416 prefixFilters.
	SLURMFiltered int
	// SLURMAdded is the number of VRPs added by RFC 8416 prefixAssertions.
	SLURMAdded int
}

// EffectiveTimestamp returns the time the dataset's data dates from:
// GeneratedAt when non-zero, otherwise ModifiedAt. It is zero when the
// dataset declares neither.
//
//nolint:gocritic // A value receiver works on temporary metadata snapshots.
func (metadata Metadata) EffectiveTimestamp() time.Time {

	if !metadata.GeneratedAt.IsZero() {
		return metadata.GeneratedAt
	}

	return metadata.ModifiedAt
}
