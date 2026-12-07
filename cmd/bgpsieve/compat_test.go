package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestResolvePersonalityPrecedence(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name    string
		args    []string
		envVal  string
		want    bgpsieve.Compat
		wantSrv string
		wantErr bool
	}{
		{
			name:    "default_bgpsieve_native",
			args:    []string{"bgpsieve", "192.0.2.0/24"},
			want:    bgpsieve.CompatNative,
			wantSrv: "rr.ntt.net:43",
		},
		{
			name:    "argv0_bgpq3_symlink",
			args:    []string{"/usr/lib/bgpsieve/compat/bgpq3", "192.0.2.0/24"},
			want:    bgpsieve.CompatBgpq3,
			wantSrv: "whois.radb.net:43",
		},
		{
			name:    "argv0_bgpq3_exe",
			args:    []string{"bgpq3.exe", "192.0.2.0/24"},
			want:    bgpsieve.CompatBgpq3,
			wantSrv: "whois.radb.net:43",
		},
		{
			name:    "argv0_bgpq4_symlink",
			args:    []string{"/usr/lib/bgpsieve/compat/bgpq4", "192.0.2.0/24"},
			want:    bgpsieve.CompatBgpq4,
			wantSrv: "rr.ntt.net:43",
		},
		{
			name:    "argv0_bgpq4_versioned",
			args:    []string{"/opt/bin/bgpq4-1.17", "192.0.2.0/24"},
			want:    bgpsieve.CompatBgpq4,
			wantSrv: "rr.ntt.net:43",
		},
		{
			name:    "env_overrides_argv0",
			args:    []string{"bgpq3", "192.0.2.0/24"},
			envVal:  "bgpq4",
			want:    bgpsieve.CompatBgpq4,
			wantSrv: "rr.ntt.net:43",
		},
		{
			name:    "flag_overrides_env_and_argv0",
			args:    []string{"bgpq4", "--compat", "bgpq3", "192.0.2.0/24"},
			envVal:  "native",
			want:    bgpsieve.CompatBgpq3,
			wantSrv: "whois.radb.net:43",
		},
		{
			name:    "flag_equals_syntax",
			args:    []string{"bgpsieve", "--compat=bgpq4", "192.0.2.0/24"},
			want:    bgpsieve.CompatBgpq4,
			wantSrv: "rr.ntt.net:43",
		},
		{
			name:    "flag_after_double_dash_ignored",
			args:    []string{"bgpq4", "--", "--compat=bgpq3"},
			want:    bgpsieve.CompatBgpq4,
			wantSrv: "rr.ntt.net:43",
		},
		{
			name:    "invalid_compat_flag",
			args:    []string{"bgpsieve", "--compat", "bgpq5", "192.0.2.0/24"},
			wantErr: true,
		},
		{
			name:    "missing_compat_value",
			args:    []string{"bgpsieve", "--compat"},
			wantErr: true,
		},
		{
			name:    "invalid_compat_env",
			args:    []string{"bgpsieve", "192.0.2.0/24"},
			envVal:  "bogus",
			wantErr: true,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			env := func(k string) string {

				if k == "BGPSIEVE_COMPAT" {
					return test.envVal
				}

				return ""
			}

			got, err := resolvePersonality(test.args, env)
			if test.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != test.want {
				t.Fatalf("personality = %q, want %q", got, test.want)
			}

			if srv := defaultServerForCompat(got); srv != test.wantSrv {
				t.Fatalf("default server = %q, want %q", srv, test.wantSrv)
			}
		})
	}
}

func TestParseCLIArgsBgpq4Personality(t *testing.T) {

	t.Parallel()

	t.Run("valid_flags", func(t *testing.T) {

		t.Parallel()

		cases := []struct {
			name  string
			args  []string
			check func(t *testing.T, cfg *cliConfig)
		}{
			{
				name: "defaults_and_irrd4_flags",
				args: []string{"bgpq4", "AS-EXAMPLE"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if cfg.compat != bgpsieve.CompatBgpq4 {
						t.Errorf("compat = %q, want bgpq4", cfg.compat)
					}

					if cfg.request.Addr != "rr.ntt.net:43" {
						t.Errorf("addr = %q, want rr.ntt.net:43", cfg.request.Addr)
					}

					if !cfg.request.ASN32 || !cfg.request.UseAQuery || !cfg.request.UseServerExclude {
						t.Errorf("expected ASN32, UseAQuery, and UseServerExclude enabled")
					}
				},
			},
			{
				name: "mikrotik6_and_mikrotik7_bundled",
				args: []string{"bgpq4", "-AK7l", "CUST", "192.0.2.0/24"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if cfg.request.Vendor != bgpsieve.VendorMikroTik7 || !cfg.request.Aggregate || cfg.request.Name != "CUST" {
						t.Errorf("got vendor=%q agg=%v name=%q", cfg.request.Vendor, cfg.request.Aggregate, cfg.request.Name)
					}
				},
			},
			{
				name: "mikrotik7_separate_flag",
				args: []string{"bgpq4", "-K", "-7", "192.0.2.0/24"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if cfg.request.Vendor != bgpsieve.VendorMikroTik7 {
						t.Errorf("vendor = %q, want mikrotik7", cfg.request.Vendor)
					}
				},
			},
			{
				name: "nokia_srl_bundled",
				args: []string{"bgpq4", "-An2l", "SRL", "192.0.2.0/24"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if cfg.request.Vendor != bgpsieve.VendorNokiaSRL || !cfg.request.Aggregate || cfg.request.Name != "SRL" {
						t.Errorf("got vendor=%q agg=%v name=%q", cfg.request.Vendor, cfg.request.Aggregate, cfg.request.Name)
					}
				},
			},
			{
				name: "arista_enables_sequence",
				args: []string{"bgpq4", "-e", "192.0.2.0/24"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if cfg.request.Vendor != bgpsieve.VendorArista || !cfg.request.Sequence {
						t.Errorf("got vendor=%q seq=%v", cfg.request.Vendor, cfg.request.Sequence)
					}
				},
			},
			{
				name: "huawei_xpl",
				args: []string{"bgpq4", "-u", "192.0.2.0/24"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if cfg.request.Vendor != bgpsieve.VendorHuaweiXPL {
						t.Errorf("vendor = %q, want huawei-xpl", cfg.request.Vendor)
					}
				},
			},
			{
				name: "juniper_origin_as_list_H",
				args: []string{"bgpq4", "-J", "-H", "100", "AS-EXAMPLE"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if cfg.request.Generation != bgpsieve.GenASList || cfg.request.ASNumber != 100 {
						t.Errorf("got gen=%q asn=%d", cfg.request.Generation, cfg.request.ASNumber)
					}
				},
			},
			{
				name: "p_enables_special_and_as23456",
				args: []string{"bgpq4", "-p", "-3", "AS-EXAMPLE"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if !cfg.request.AllowSpecialASNs || !cfg.request.AllowAS23456 || !cfg.request.ASN32 {
						t.Errorf("expected AllowSpecialASNs, AllowAS23456, ASN32")
					}
				},
			},
			{
				name: "hyper_long_flag",
				args: []string{"bgpq4", "--hyper", "192.0.2.0/24"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if !cfg.request.HyperAggregate {
						t.Errorf("expected HyperAggregate=true")
					}
				},
			},
			{
				name: "aggregate_with_custom_format_allowed",
				args: []string{"bgpq4", "-AF", `%n/%l\n`, "192.0.2.0/24"},
				check: func(t *testing.T, cfg *cliConfig) {

					t.Helper()
					if !cfg.request.Aggregate || cfg.request.Vendor != bgpsieve.VendorFormat {
						t.Errorf("got agg=%v vendor=%q", cfg.request.Aggregate, cfg.request.Vendor)
					}

					if err := cfg.request.Validate(nil); err != nil {
						t.Errorf("Validate(-AF in bgpq4) failed: %v", err)
					}
				},
			},
		}

		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {

				t.Parallel()
				cfg, err := parseCLIArgs(test.args, emptyEnv)
				if err != nil {
					t.Fatalf("parseCLIArgs(%v) error: %v", test.args, err)
				}

				test.check(t, cfg)
			})
		}
	})

	t.Run("short_v_prints_version", func(t *testing.T) {

		t.Parallel()
		_, err := parseCLIArgs([]string{"bgpq4", "-v"}, emptyEnv)
		if !errors.Is(err, errShowVersion) {
			t.Fatalf("err = %v, want errShowVersion", err)
		}
	})

	t.Run("rejected_flags_in_bgpq4_mode", func(t *testing.T) {

		t.Parallel()

		bad := [][]string{
			{"bgpq4", "-2", "192.0.2.0/24"},
			{"bgpq4", "-7", "192.0.2.0/24"},
			{"bgpq4", "-K", "-2", "192.0.2.0/24"},
			{"bgpq4", "-n", "-7", "192.0.2.0/24"},
			{"bgpq4", "-nK7", "192.0.2.0/24"},
			{"bgpq4", "-D", "AS100"},
			{"bgpq4", "-I", "127.0.0.1", "192.0.2.0/24"},
			{"bgpq4", "-P", "192.0.2.0/24"},
			{"bgpq4", "-x", "192.0.2.0/24"},
			{"bgpq4", "-f", "0", "AS100"},
			{"bgpq4", "-H", "0", "AS100"},
			{"bgpq4", "-K", "--vendor", "arista", "192.0.2.0/24"},
		}

		for _, args := range bad {
			if _, err := parseCLIArgs(args, emptyEnv); err == nil {
				t.Errorf("parseCLIArgs(%v) succeeded, want error", args)
			}
		}
	})

	t.Run("bgpq4_validation_rejects_t_with_juniper", func(t *testing.T) {

		t.Parallel()
		cfg, err := parseCLIArgs([]string{"bgpq4", "-t", "-J", "AS100"}, emptyEnv)
		if err != nil {
			t.Fatalf("parse error: %v", err)
		}

		if err := cfg.request.Validate(nil); err == nil {
			t.Fatalf("expected Validate error for bgpq4 -t -J")
		}
	})
}

func TestParseCLIArgsBgpq3AndNativePersonalities(t *testing.T) {

	t.Parallel()

	t.Run("bgpq3_mode_defaults_and_restrictions", func(t *testing.T) {

		t.Parallel()

		cfg, err := parseCLIArgs([]string{"bgpq3", "-2", "-H", "-P", "-D", "-I", "127.0.0.1", "192.0.2.0/24"}, emptyEnv)
		if err != nil {
			t.Fatalf("parseCLIArgs error: %v", err)
		}

		if cfg.request.Addr != "whois.radb.net:43" {
			t.Errorf("addr = %q, want whois.radb.net:43", cfg.request.Addr)
		}

		if !cfg.request.AllowAS23456 || !cfg.request.HyperAggregate || !cfg.request.ASDot || cfg.localAddr != "127.0.0.1" {
			t.Errorf("unexpected bgpq3 flags: %+v", cfg)
		}

		if cfg.request.UseAQuery || cfg.request.UseServerExclude {
			t.Errorf("bgpq3 mode must not enable IRRd 4 !a/!e by default")
		}

		for _, args := range [][]string{
			{"bgpq3", "-e", "192.0.2.0/24"},
			{"bgpq3", "-K", "192.0.2.0/24"},
			{"bgpq3", "-u", "192.0.2.0/24"},
		} {
			if _, err := parseCLIArgs(args, emptyEnv); err == nil {
				t.Errorf("parseCLIArgs(%v) succeeded in bgpq3 mode, want error", args)
			}
		}
	})

	t.Run("native_mode_accepts_bgpq4_vendors_and_keeps_bgpq3_flags", func(t *testing.T) {

		t.Parallel()

		cfg, err := parseCLIArgs([]string{"bgpsieve", "-e", "192.0.2.0/24"}, emptyEnv)
		if err != nil {
			t.Fatalf("parseCLIArgs(-e) error: %v", err)
		}

		if cfg.request.Vendor != bgpsieve.VendorArista || !cfg.request.Sequence || cfg.request.Addr != "rr.ntt.net:43" {
			t.Errorf("unexpected native -e config: %+v", cfg.request)
		}

		if cfg.request.UseAQuery || !cfg.request.UseServerExclude {
			t.Errorf("native mode should keep UseAQuery=false and UseServerExclude=true")
		}

		cfgK, err := parseCLIArgs([]string{"bgpsieve", "-K", "192.0.2.0/24"}, emptyEnv)
		if err != nil || cfgK.request.Vendor != bgpsieve.VendorMikroTik6 {
			t.Fatalf("native -K: cfg=%+v err=%v", cfgK, err)
		}

		cfgU, err := parseCLIArgs([]string{"bgpsieve", "-u", "192.0.2.0/24"}, emptyEnv)
		if err != nil || cfgU.request.Vendor != bgpsieve.VendorHuaweiXPL {
			t.Fatalf("native -u: cfg=%+v err=%v", cfgU, err)
		}
	})
}

func TestBgpq4EndToEndViaRun(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("", "!iAS-DEMO,1", "AS100", "AS196618")
	srv.SetFixture("", "!iAS-DEMO", "AS100", "AS196618")
	srv.SetFixture("", "!gas100", "192.0.2.0/25", "192.0.2.128/25")
	srv.SetFixture("", "!gas196618", "198.51.100.0/24")

	t.Run("bgpq4_arista_and_aquery", func(t *testing.T) {

		t.Parallel()

		var stdout, stderr bytes.Buffer
		code := runWithExitCode(context.Background(), []string{
			"bgpq4", "-h", srv.Addr(), "-Ael", "DEMO", "AS-DEMO",
		}, emptyEnv, &stdout, &stderr)

		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
		}

		out := stdout.String()
		if !strings.Contains(out, "ip prefix-list DEMO\n   seq 1 permit 192.0.2.0/24") {
			t.Fatalf("unexpected Arista output:\n%s", out)
		}
	})

	t.Run("bgpq4_custom_format_with_A", func(t *testing.T) {

		t.Parallel()

		var stdout, stderr bytes.Buffer
		code := runWithExitCode(context.Background(), []string{
			"bgpq4", "-h", srv.Addr(), "-AF", `%n/%l\n`, "AS-DEMO",
		}, emptyEnv, &stdout, &stderr)

		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
		}

		if got, want := stdout.String(), "192.0.2.0/24\n198.51.100.0/24\n"; got != want {
			t.Fatalf("stdout = %q, want %q", got, want)
		}
	})

	t.Run("bgpq4_juniper_origin_as_list", func(t *testing.T) {

		t.Parallel()

		var stdout, stderr bytes.Buffer
		code := runWithExitCode(context.Background(), []string{
			"bgpq4", "-h", srv.Addr(), "-J", "-H", "100", "-l", "ORIGIN", "AS-DEMO",
		}, emptyEnv, &stdout, &stderr)

		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
		}

		if !strings.Contains(stdout.String(), "as-list-group ORIGIN") || !strings.Contains(stdout.String(), "as-list a0 members 100;") || !strings.Contains(stdout.String(), "as-list a1 members [ 196618 ];") {
			t.Fatalf("unexpected JunOS -H output:\n%s", stdout.String())
		}
	})
}
