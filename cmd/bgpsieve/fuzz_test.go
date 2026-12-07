package main

import (
	"strings"
	"testing"
)

func FuzzParseCLIArgs(f *testing.F) {

	seeds := []string{
		"bgpsieve\x00-AJEl\x00TEST\x00192.0.2.0/24",
		"bgpq3\x00-2\x00-H\x00-D\x00-l\x00NN\x00AS-EXAMPLE",
		"bgpq4\x00-AK7l\x00MT7\x00AS-EXAMPLE",
		"bgpq4\x00-An2l\x00SRL\x00192.0.2.0/24",
		"bgpq4\x00-J\x00-H\x00100\x00-l\x00ORIGIN\x00AS-DEMO",
		"bgpq4\x00-AF\x00%n/%l\\n\x00192.0.2.0/24",
		"bgpsieve\x00--compat=bgpq4\x00-e\x00-m\x0024\x00-r\x0016\x00-R\x0024\x00AS100\x00EXCEPT\x00AS200",
		"bgpsieve\x00--compat\x00bgpq3\x00-3j\x00-f\x000\x00AS-TEST",
	}

	for _, seed := range seeds {
		f.Add(seed, "")
		f.Add(seed, "bgpq4")
		f.Add(seed, "bgpq3")
	}

	f.Fuzz(func(t *testing.T, rawArgs, envCompat string) {

		args := strings.Split(rawArgs, "\x00")
		if len(args) > 32 {
			args = args[:32]
		}

		env := func(k string) string {

			if k == "BGPSIEVE_COMPAT" {
				return envCompat
			}

			return ""
		}

		cfg, err := parseCLIArgs(args, env)
		if err != nil {
			return
		}

		if cfg == nil {
			t.Fatal("parseCLIArgs returned nil config without error")
		}

		_ = cfg.request.Validate(nil)
	})
}
