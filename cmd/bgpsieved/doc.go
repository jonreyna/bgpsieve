// Command bgpsieved runs the BGP routing policy filter HTTP service and Web UI
// built on Go kit middlewares, log/slog trace-correlated logging, Prometheus
// metrics, and OpenTelemetry tracing.
//
// Usage:
//
//	bgpsieved [flags]
//
// Key flags:
//   - -config PATH: load YAML/JSON configuration file (overridden by BGPSIEVE_* env vars and flags)
//   - -validate-config: validate the merged configuration and startup templates, then exit
//   - -print-config: print the effective configuration as redacted YAML, then exit
//   - -version: print version and attribution, then exit
//   - -listen ADDR: primary HTTP listen address (default :8080)
//   - -metrics-listen ADDR: optional internal listen address for /metrics and pprof
//   - -log-level LEVEL: log severity (debug, info, warn, error)
//   - -log-format FORMAT: log format (json, gcp_json, text)
//   - -enable-ui: mount the embedded Web UI (/) and OpenAPI docs (/docs, /openapi.yaml)
//   - -template-dir DIR: startup directory of *.tmpl vendor plugins
//   - -backend NAME=HOST[:PORT]: allowlisted IRRd backend (repeatable)
//   - -default-backend NAME: default allowlisted IRRd backend
//   - -public-polite-mode: enable public IRRd politeness throttling and circuit breakers
//   - -rpki-vrps-path / -rpki-vrps-url / -rpki-slurm-path / -rpki-refresh-interval / -rpki-max-age:
//     configure server-managed RPKI VRP loading and periodic refresh
//
// Sending SIGHUP reloads the log level from the configured sources without
// dropping in-flight connections. SIGINT and SIGTERM drain HTTP listeners
// cleanly within server.shutdown_timeout.
//
// Exit codes:
//   - 0: clean shutdown, --version, --validate-config, or --print-config succeeded
//   - 1: flag, configuration, listener, or runtime server error
//
// Derived from bgpq3 by Alexandre Snarskii (snar@snar.spb.ru, 2007-2026).
package main
