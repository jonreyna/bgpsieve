package config

// UIConfig controls whether the embedded Web UI and OpenAPI documentation
// routes are mounted.
type UIConfig struct {
	// Enabled mounts /, /docs, and /static/* when true.
	Enabled bool `yaml:"enabled"`
}
