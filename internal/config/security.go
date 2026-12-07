package config

import "log/slog"

// Security holds authentication credentials gating administrative endpoints.
type Security struct {
	// AdminToken gates DELETE /v1/cache, GET /v1/cache/stats, and admin operations.
	// It is always redacted in --print-config output and slog records.
	AdminToken string `yaml:"admin_token"`
}

// LogValue implements [slog.LogValuer] so accidental logging of [Security]
// never emits [Security.AdminToken] in cleartext.
func (security Security) LogValue() slog.Value {

	if security.AdminToken == "" {
		return slog.GroupValue(slog.String("admin_token", ""))
	}

	return slog.GroupValue(slog.String("admin_token", redactedValue))
}
