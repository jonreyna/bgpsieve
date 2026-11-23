// Package config loads, merges, and validates configuration for the bgpsieved
// HTTP service.
//
// Configuration is resolved across standard Unix and XDG locations in strict
// priority order (explicit --config flag, BGPSIEVE_CONFIG, ./bgpsieved.yaml,
// $XDG_CONFIG_HOME/bgpsieve/bgpsieved.yaml, /etc/bgpsieve/bgpsieved.yaml, and
// compiled-in defaults), then overlaid with BGPSIEVE_* environment variables
// (plus Cloud Run PORT fallback) and explicit CLI flags.
//
// Derived from bgpq3 by Alexandre Snarskii (snar@snar.spb.ru, 2007-2026).
package config
