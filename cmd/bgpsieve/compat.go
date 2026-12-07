package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jonreyna/bgpsieve"
)

const (
	defaultServerNative = "rr.ntt.net:43"
	defaultServerBgpq3  = "whois.radb.net:43"
	defaultServerBgpq4  = "rr.ntt.net:43"
)

func resolvePersonality(args []string, getenv func(string) string) (bgpsieve.Compat, error) {

	if explicit, found, err := scanCompatFlag(args); err != nil {
		return "", err
	} else if found {
		return parseCompatValue(explicit)
	}

	if getenv != nil {
		if envVal := strings.TrimSpace(getenv("BGPSIEVE_COMPAT")); envVal != "" {
			return parseCompatValue(envVal)
		}
	}

	if len(args) > 0 {
		base := strings.ToLower(filepath.Base(args[0]))
		switch {
		case base == "bgpq3" || strings.HasPrefix(base, "bgpq3."):
			return bgpsieve.CompatBgpq3, nil

		case base == "bgpq4" || strings.HasPrefix(base, "bgpq4.") || strings.HasPrefix(base, "bgpq4-"):
			return bgpsieve.CompatBgpq4, nil
		}
	}

	return bgpsieve.CompatNative, nil
}

func scanCompatFlag(args []string) (string, bool, error) {

	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}

		if val, ok := strings.CutPrefix(arg, "--compat="); ok {
			return val, true, nil
		}

		if arg == "--compat" {
			if i+1 >= len(args) {
				return "", false, fmt.Errorf("%w: --compat requires a value (native, bgpq3, or bgpq4)", errInvalidFlag)
			}

			return args[i+1], true, nil
		}
	}

	return "", false, nil
}

func parseCompatValue(raw string) (bgpsieve.Compat, error) {

	c := bgpsieve.Compat(strings.ToLower(strings.TrimSpace(raw)))
	switch c {
	case "", bgpsieve.CompatNative:
		return bgpsieve.CompatNative, nil

	case bgpsieve.CompatBgpq3:
		return bgpsieve.CompatBgpq3, nil

	case bgpsieve.CompatBgpq4:
		return bgpsieve.CompatBgpq4, nil

	default:
		return "", fmt.Errorf("%w: invalid --compat mode %q (expected native, bgpq3, or bgpq4)", errInvalidFlag, raw)
	}
}

func defaultServerForCompat(c bgpsieve.Compat) string {

	switch c {
	case bgpsieve.CompatBgpq3:
		return defaultServerBgpq3

	case bgpsieve.CompatBgpq4:
		return defaultServerBgpq4

	case "", bgpsieve.CompatNative:
		return defaultServerNative

	default:
		return defaultServerNative
	}
}
