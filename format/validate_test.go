package format_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve/format"
)

func TestValidateMatch(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name            string
		match           string
		allowDelimiters bool
		wantErr         bool
	}{
		{name: "empty", match: ""},
		{name: "plain_condition", match: "community blackhole"},
		{name: "tab", match: "community\tblackhole"},
		{name: "longest", match: strings.Repeat("x", 1024)},
		{name: "too_long", match: strings.Repeat("x", 1025), wantErr: true},
		{name: "control_character", match: "community\x01blackhole", wantErr: true},
		{name: "delete_character", match: "community\x7f", wantErr: true},
		{name: "control_character_with_delimiters", match: "community\x01", allowDelimiters: true, wantErr: true},
		{name: "newline", match: "community x\naccept", wantErr: true},
		{name: "carriage_return", match: "community x\raccept", wantErr: true},
		{name: "brace", match: "community x } then accept {", wantErr: true},
		{name: "semicolon", match: "community x; accept", wantErr: true},
		{name: "hash_comment", match: "community x # hide", wantErr: true},
		{name: "c_comment_start", match: "community x /* hide", wantErr: true},
		{name: "c_comment_end", match: "x */ accept", wantErr: true},
		{name: "delimiters_allowed", match: "community blackhole;\n    protocol bgp", allowDelimiters: true},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			err := format.ValidateMatch(test.match, test.allowDelimiters)
			if test.wantErr != errors.Is(err, format.ErrInvalidMatch) {
				t.Fatalf("ValidateMatch(%q, %v) = %v, want error %v", test.match, test.allowDelimiters, err, test.wantErr)
			}
		})
	}
}

func TestValidateName(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "empty_means_default", input: ""},
		{name: "allowed_punctuation", input: "AS-FOO_v4.in:1/term"},
		{name: "longest", input: strings.Repeat("N", 256)},
		{name: "too_long", input: strings.Repeat("N", 257), wantErr: true},
		{name: "space", input: "BAD NAME", wantErr: true},
		{name: "newline", input: "GOOD\nip prefix-list EVIL permit 0.0.0.0/0", wantErr: true},
		{name: "brace", input: "bad{stanza}", wantErr: true},
		{name: "quote", input: `bad"name`, wantErr: true},
		{name: "non_ascii", input: "naïve", wantErr: true},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			err := format.ValidateName(test.input)
			if test.wantErr != errors.Is(err, format.ErrInvalidName) {
				t.Fatalf("ValidateName(%q) = %v, want error %v", test.input, err, test.wantErr)
			}
		})
	}
}

// TestRenderersRejectUnsafeNameAndMatch checks every registered vendor, in
// each generation it supports, so no renderer can skip the checks.
func TestRenderersRejectUnsafeNameAndMatch(t *testing.T) {

	t.Parallel()

	reg := format.DefaultRegistry()
	res := buildTestPrefixResult([]string{"192.0.2.0/24"}, []string{"2001:db8::/32"}, false)
	res.ASNs.Add(100)

	cases := []struct {
		name    string
		opts    format.Options
		wantErr error
	}{
		{name: "unsafe_name", opts: format.Options{Name: "NN\nip prefix-list EVIL permit 0.0.0.0/0"}, wantErr: format.ErrInvalidName},
		{name: "unsafe_match", opts: format.Options{Match: "community x; } then accept;"}, wantErr: format.ErrInvalidMatch},
		{name: "match_delimiters_allowed", opts: format.Options{Match: "community x;\n    protocol bgp", AllowMatchDelimiters: true}},
	}

	for _, spec := range reg.List() {
		for _, gen := range spec.SupportedGenerations {
			for _, test := range cases {
				t.Run(string(spec.Vendor)+"/"+string(gen)+"/"+test.name, func(t *testing.T) {

					t.Parallel()

					opts := test.opts
					opts.Generation = gen
					opts.ASNumber = 100
					opts.CustomFormat = "%n/%l\n"

					var out bytes.Buffer
					err := spec.Formatter.Format(context.Background(), &out, res, &opts)
					if !errors.Is(err, test.wantErr) {
						t.Fatalf("Format error = %v, want %v", err, test.wantErr)
					}

					if test.wantErr != nil && out.Len() > 0 {
						t.Fatalf("Format wrote %q before refusing", out.String())
					}
				})
			}
		}
	}
}

func TestTemplateFormatterRejectsUnsafeNameAndMatch(t *testing.T) {

	t.Parallel()

	tmpl, err := format.NewTemplate("echo", "{{.Name}} {{.Match}}\n", 1<<10)
	if err != nil {
		t.Fatalf("NewTemplate: %v", err)
	}

	res := buildTestPrefixResult([]string{"192.0.2.0/24"}, nil, false)
	cases := []struct {
		name    string
		opts    format.Options
		wantErr error
	}{
		{name: "unsafe_name", opts: format.Options{Name: "bad name"}, wantErr: format.ErrInvalidName},
		{name: "unsafe_match", opts: format.Options{Match: "x; }"}, wantErr: format.ErrInvalidMatch},
		{name: "safe", opts: format.Options{Name: "OK", Match: "community x"}},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			var out bytes.Buffer
			if err := tmpl.Format(context.Background(), &out, res, &test.opts); !errors.Is(err, test.wantErr) {
				t.Fatalf("Format error = %v, want %v", err, test.wantErr)
			}
		})
	}
}
