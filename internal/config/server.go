package config

import "time"

// Server configures the public HTTP listener, optional internal metrics
// listener, CORS allowlist, trusted proxy settings, and server timeouts.
type Server struct {
	// Listen is the TCP listen address for the primary HTTP API server.
	Listen string `yaml:"listen"`
	// MetricsListen is an optional internal TCP listen address for /metrics,
	// PUT /admin/log-level, and opt-in /debug/pprof/* handlers.
	MetricsListen string `yaml:"metrics_listen"`
	// EnablePprof mounts /debug/pprof/* exclusively on MetricsListen when true.
	EnablePprof bool `yaml:"enable_pprof"`
	// CORSAllowedOrigins is an optional allowlist of browser Origin values.
	CORSAllowedOrigins []string `yaml:"cors_allowed_origins"`
	// TrustedProxies configures trusted reverse-proxy CIDRs and client IP header extraction.
	TrustedProxies TrustedProxies `yaml:"trusted_proxies"`
	// ReadHeaderTimeout bounds the time spent reading HTTP request headers.
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	// ReadTimeout bounds the total duration for reading an entire HTTP request.
	ReadTimeout time.Duration `yaml:"read_timeout"`
	// WriteTimeout bounds the maximum duration before timing out response writes.
	WriteTimeout time.Duration `yaml:"write_timeout"`
	// IdleTimeout bounds how long keep-alive connections remain open while idle.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// ShutdownDrain waits after readiness drops before closing listeners.
	ShutdownDrain time.Duration `yaml:"shutdown_drain"`
	// ShutdownTimeout bounds graceful HTTP drain duration during SIGINT/SIGTERM.
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
	// HSTSMaxAge is the max-age, rounded down to whole seconds, of the
	// Strict-Transport-Security header the primary listener adds to every
	// response. Zero, the default, sends no header. Set it only when every
	// client reaches the server over HTTPS, such as behind a TLS-terminating
	// proxy, because browsers keep refusing plain HTTP for the whole period.
	HSTSMaxAge time.Duration `yaml:"hsts_max_age"`
}
