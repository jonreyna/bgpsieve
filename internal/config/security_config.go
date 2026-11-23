package config

// SecurityConfig holds authentication credentials gating administrative endpoints.
type SecurityConfig struct {
	// AdminToken gates DELETE /v1/cache, GET /v1/cache/stats, and admin operations.
	// It is always redacted in --print-config output.
	AdminToken string `yaml:"admin_token"`
}
