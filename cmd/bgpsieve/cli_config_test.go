package main

import (
	"testing"
)

func TestParseCLIArgsAristaSequence(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name      string
		args      []string
		wantSeq   bool
		wantValid bool
	}{
		{
			name:      "native_prefix_list_numbers_entries",
			args:      []string{"bgpsieve", "-e", "192.0.2.0/24"},
			wantSeq:   true,
			wantValid: true,
		},
		{
			name:      "native_eacl_numbers_entries",
			args:      []string{"bgpsieve", "-e", "-E", "192.0.2.0/24"},
			wantSeq:   true,
			wantValid: true,
		},
		{
			name:      "native_as_path",
			args:      []string{"bgpsieve", "-e", "-f", "64500", "AS64500"},
			wantValid: true,
		},
		{
			name:      "native_outbound_as_path",
			args:      []string{"bgpsieve", "-e", "-G", "64500", "AS64500"},
			wantValid: true,
		},
		{
			name:      "native_long_vendor_as_path",
			args:      []string{"bgpsieve", "--vendor", "arista", "-f", "64500", "AS64500"},
			wantValid: true,
		},
		{
			name:      "bgpq4_prefix_list_numbers_entries",
			args:      []string{"bgpq4", "-e", "192.0.2.0/24"},
			wantSeq:   true,
			wantValid: true,
		},
		{
			name:      "bgpq4_as_path",
			args:      []string{"bgpq4", "-e", "-f", "64500", "AS64500"},
			wantValid: true,
		},
		{
			name:      "bgpq4_outbound_as_path",
			args:      []string{"bgpq4", "-e", "-G", "64500", "AS64500"},
			wantValid: true,
		},
		{
			// An explicit -s still asks for something AS-path mode can't do.
			name:    "explicit_sequence_with_as_path_is_rejected",
			args:    []string{"bgpsieve", "-e", "-s", "-f", "64500", "AS64500"},
			wantSeq: true,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			cfg, err := parseCLIArgs(test.args, emptyEnv)
			if err != nil {
				t.Fatalf("parseCLIArgs(%q) error: %v", test.args, err)
			}

			if cfg.request.Sequence != test.wantSeq {
				t.Errorf("Sequence = %v, want %v", cfg.request.Sequence, test.wantSeq)
			}

			err = cfg.request.Validate(nil)
			if test.wantValid && err != nil {
				t.Errorf("Validate() error: %v", err)
			}

			if !test.wantValid && err == nil {
				t.Error("Validate() succeeded, want a sequence error")
			}
		})
	}
}
