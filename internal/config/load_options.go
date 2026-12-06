package config

import "time"

// LoadOptions supplies explicit CLI overrides and injectable OS hooks for
// deterministic configuration discovery and testing.
type LoadOptions struct {
	// ConfigPath is an explicit --config file path (fail-fast if unreadable).
	ConfigPath string
	// Listen overrides server.listen when non-nil.
	Listen *string
	// MetricsListen overrides server.metrics_listen when non-nil.
	MetricsListen *string
	// LogLevel overrides logging.level when non-nil.
	LogLevel *string
	// LogFormat overrides logging.format when non-nil.
	LogFormat *string
	// EnableUI overrides ui.enabled when non-nil.
	EnableUI *bool
	// TemplateDir overrides plugins.template_dir when non-nil.
	TemplateDir *string
	// DefaultBackend overrides irrd.default_backend when non-nil.
	DefaultBackend *string
	// PublicPoliteMode overrides irrd.polite.enabled when non-nil.
	PublicPoliteMode *bool
	// Backends merges or replaces irrd.backends entries when non-empty.
	Backends map[string]string
	// RPKIVRPsPath overrides rpki.vrps_path when non-nil.
	RPKIVRPsPath *string
	// RPKIVRPsURL overrides rpki.vrps_url when non-nil.
	RPKIVRPsURL *string
	// RPKISLURMPath overrides rpki.slurm_path when non-nil.
	RPKISLURMPath *string
	// RPKIRefreshInterval overrides rpki.refresh_interval when non-nil.
	RPKIRefreshInterval *time.Duration
	// RPKIMaxAge overrides rpki.max_age when non-nil.
	RPKIMaxAge *time.Duration
	// Getenv optionally replaces os.Getenv for testing.
	Getenv func(string) string
	// Getwd optionally replaces os.Getwd for testing.
	Getwd func() (string, error)
	// UserHomeDir optionally replaces os.UserHomeDir for testing.
	UserHomeDir func() (string, error)
	// SystemConfigDir optionally overrides /etc/bgpsieve for testing.
	SystemConfigDir string
}
