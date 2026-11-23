package config

// LoggingConfig configures structured slog verbosity and output encoding.
type LoggingConfig struct {
	// Level sets the initial slog severity (debug, info, warn, or error).
	Level string `yaml:"level"`
	// Format selects log encoding (json, gcp_json, or text).
	Format string `yaml:"format"`
}
