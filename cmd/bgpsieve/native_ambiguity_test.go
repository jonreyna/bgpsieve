package main

import (
	"errors"
	"testing"
)

func TestParseCLIArgsNativeAmbiguities(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name    string
		args    []string
		wantErr error
	}{
		{name: "native_n2_bundled", args: []string{"bgpsieve", "-n2", "AS-FOO"}, wantErr: errNativeNokiaSRL},
		{name: "native_n_then_2", args: []string{"bgpsieve", "-n", "-A", "-2", "AS-FOO"}, wantErr: errNativeNokiaSRL},
		{name: "native_2_then_n", args: []string{"bgpsieve", "-2n", "AS-FOO"}},
		{name: "native_H_then_number", args: []string{"bgpsieve", "-H", "65000", "AS-FOO"}, wantErr: errNativeHyperASN},
		{name: "native_bundled_JH_then_number", args: []string{"bgpsieve", "-JH", "65000"}, wantErr: errNativeHyperASN},
		{name: "native_H_then_asn_object", args: []string{"bgpsieve", "-H", "AS65000"}},
		{name: "native_H_not_last_flag", args: []string{"bgpsieve", "-H", "-J", "AS65000"}},
		{name: "native_long_hyper_then_number", args: []string{"bgpsieve", "--hyper", "-l", "65000", "AS-FOO"}},
		{name: "bgpq3_n2", args: []string{"bgpq3", "-n2", "AS-FOO"}},
		{name: "bgpq3_H_then_number", args: []string{"bgpq3", "-H", "192.0.2.0/24"}},
		{name: "bgpq4_n2", args: []string{"bgpq4", "-n2", "AS-FOO"}},
		{name: "bgpq4_H_number", args: []string{"bgpq4", "-H", "65000", "AS-FOO"}},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			_, err := parseCLIArgs(test.args, emptyEnv)
			if test.wantErr == nil {
				if err != nil {
					t.Fatalf("parseCLIArgs(%q) error = %v, want nil", test.args, err)
				}

				return
			}

			if !errors.Is(err, test.wantErr) {
				t.Fatalf("parseCLIArgs(%q) error = %v, want %v", test.args, err, test.wantErr)
			}
		})
	}
}
