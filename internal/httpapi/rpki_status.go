package httpapi

import "time"

// RPKIStatus describes the current state of the server-managed RPKI VRP table
// returned by GET /v1/rpki and embedded in GET /v1/status.
type RPKIStatus struct {
	// Enabled reports whether bgpsieved has a configured VRP source.
	Enabled bool `json:"enabled"`
	// Loaded reports whether a VRP table is currently active in memory.
	Loaded bool `json:"loaded"`
	// Stale reports whether the active dataset is missing or older than max_age.
	Stale bool `json:"stale"`
	// SourceType identifies the configured source kind ("none", "file", or "url").
	SourceType string `json:"source_type"`
	// VRPCount is the number of active VRPs after SLURM processing.
	VRPCount int `json:"vrp_count"`
	// MalformedCount is the number of malformed records skipped during the last successful load.
	MalformedCount int `json:"malformed_count"`
	// SLURMFiltered is the number of VRPs removed by RFC 8416 SLURM prefix filters.
	SLURMFiltered int `json:"slurm_filtered"`
	// SLURMAdded is the number of VRPs inserted by RFC 8416 SLURM prefix assertions.
	SLURMAdded int `json:"slurm_added"`
	// GeneratedAt is the upstream VRP export timestamp when present.
	GeneratedAt *time.Time `json:"generated_at,omitempty"`
	// LoadedAt is the timestamp when the active VRP table was loaded.
	LoadedAt *time.Time `json:"loaded_at,omitempty"`
	// AgeSeconds is the age of the active VRP dataset in seconds.
	AgeSeconds *float64 `json:"age_seconds,omitempty"`
	// MaxAgeSeconds is the configured freshness ceiling in seconds.
	MaxAgeSeconds int64 `json:"max_age_seconds"`
	// RefreshCount is the total count of successful VRP loads.
	RefreshCount int64 `json:"refresh_count"`
	// RefreshErrors is the total count of failed VRP load attempts.
	RefreshErrors int64 `json:"refresh_errors"`
}
