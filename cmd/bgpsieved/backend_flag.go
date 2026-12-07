package main

import (
	"fmt"
	"maps"
	"strings"

	"github.com/jonreyna/bgpsieve/internal/config"
)

type backendFlag struct {
	values map[string]string
}

// String returns the configured backend mappings as a comma-separated list.
func (backends *backendFlag) String() string {

	if len(backends.values) == 0 {
		return ""
	}

	parts := make([]string, 0, len(backends.values))
	for k, v := range backends.values {
		parts = append(parts, k+"="+v)
	}

	return strings.Join(parts, ",")
}

// Set parses and merges one or more name=host[:port] backend entries.
func (backends *backendFlag) Set(raw string) error {

	parsed, err := config.ParseBackendsSpec(raw)
	if err != nil {
		return fmt.Errorf("backend flag: %w", err)
	}

	if backends.values == nil {
		backends.values = make(map[string]string, len(parsed))
	}

	maps.Copy(backends.values, parsed)
	return nil
}
