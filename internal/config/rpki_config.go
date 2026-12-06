package config

import (
	"strings"
	"time"
)

// RPKIConfig configures the server-managed VRP dataset and optional RFC 8416
// SLURM overrides for bgpsieved.
//
// For SSRF safety, VRP URLs are allowed only in server configuration and are
// never accepted from HTTP requests.
type RPKIConfig struct {
	// VRPsPath loads validator VRP JSON (rpki-client, Routinator, RIPE) from a local file.
	// Mutually exclusive with VRPsURL.
	VRPsPath string `yaml:"vrps_path"`
	// VRPsURL fetches validator VRP JSON from an allowlisted HTTP(S) URL.
	// Mutually exclusive with VRPsPath.
	VRPsURL string `yaml:"vrps_url"`
	// SLURMPath optionally applies an RFC 8416 SLURM file after loading VRPs.
	SLURMPath string `yaml:"slurm_path"`
	// RefreshInterval sets how often bgpsieved reloads VRPs in the background.
	RefreshInterval time.Duration `yaml:"refresh_interval"`
	// MaxAge rejects VRP datasets older than this duration when pruning requests.
	MaxAge time.Duration `yaml:"max_age"`
	// MaxBytes caps the maximum accepted VRP JSON payload size in bytes.
	MaxBytes int64 `yaml:"max_bytes"`
	// MaxVRPs caps the maximum accepted VRP record count per load.
	MaxVRPs int `yaml:"max_vrps"`
}

// Enabled reports whether either a local VRP file path or VRP URL is configured.
func (c *RPKIConfig) Enabled() bool {
	return c != nil && (strings.TrimSpace(c.VRPsPath) != "" || strings.TrimSpace(c.VRPsURL) != "")
}
