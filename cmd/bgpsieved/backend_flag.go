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

func (b *backendFlag) String() string {

	if len(b.values) == 0 {
		return ""
	}

	parts := make([]string, 0, len(b.values))
	for k, v := range b.values {
		parts = append(parts, k+"="+v)
	}

	return strings.Join(parts, ",")
}

func (b *backendFlag) Set(raw string) error {

	parsed, err := config.ParseBackendsSpec(raw)
	if err != nil {
		return fmt.Errorf("backend flag: %w", err)
	}

	if b.values == nil {
		b.values = make(map[string]string, len(parsed))
	}

	maps.Copy(b.values, parsed)
	return nil
}
