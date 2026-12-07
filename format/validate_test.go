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

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := format.ValidateMatch(tc.match, tc.allowDelimiters)
			if tc.wantErr != errors.Is(err, format.ErrInvalidMatch) {
				t.Fatalf("ValidateMatch(%q, %v) = %v, want error %v", tc.match, tc.allowDelimiters, err, tc.wantErr)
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

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := format.ValidateName(tc.input)
			if tc.wantErr != errors.Is(err, format.ErrInvalidName) {
				t.Fatalf("ValidateName(%q) = %v, want error %v", tc.input, err, tc.wantErr)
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
			for _, tc := range cases {
				t.Run(string(spec.Vendor)+"/"+string(gen)+"/"+tc.name, func(t *testing.T) {
					t.Parallel()

					opts := tc.opts
					opts.Generation = gen
					opts.ASNumber = 100
					opts.CustomFormat = "%n/%l\n"

					var out bytes.Buffer
					err := spec.Formatter.Format(context.Background(), &out, res, &opts)
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("Format error = %v, want %v", err, tc.wantErr)
					}

					if tc.wantErr != nil && out.Len() > 0 {
						t.Fatalf("Format wrote %q before refusing", out.String())
					}
				})
			}
		}
	}
}

func TestTemplateFormatterRejectsUnsafeNameAndMatch(t *testing.T) {

	t.Parallel()

	tf, err := format.NewTemplateFormatter("echo", "{{.Name}} {{.Match}}\n", 1<<10)
	if err != nil {
		t.Fatalf("NewTemplateFormatter: %v", err)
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

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := tf.Format(context.Background(), &out, res, &tc.opts); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Format error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
