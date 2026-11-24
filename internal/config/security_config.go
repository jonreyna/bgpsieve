package config

import "log/slog"

// SecurityConfig holds authentication credentials gating administrative endpoints.
type SecurityConfig struct {
	// AdminToken gates DELETE /v1/cache, GET /v1/cache/stats, and admin operations.
	// It is always redacted in --print-config output and slog records.
	AdminToken string `yaml:"admin_token"`
}

// LogValue implements [slog.LogValuer] so accidental logging of [SecurityConfig]
// never emits [SecurityConfig.AdminToken] in cleartext.
func (s SecurityConfig) LogValue() slog.Value {

	if s.AdminToken == "" {
		return slog.GroupValue(slog.String("admin_token", ""))
	}

	return slog.GroupValue(slog.String("admin_token", redactedValue))
}
