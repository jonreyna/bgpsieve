package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func writeTempRPKIFile(t *testing.T, name, content string) string {

	t.Helper()

	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}

	return p
}

func TestCLIRPKIPruning(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("", "!iAS-CUST,1", "AS100", "AS200")
	srv.SetFixture("", "!iAS-CUST", "AS100", "AS200")
	srv.SetFixture("", "!gas100", "192.0.2.0/24", "203.0.113.0/24")
	srv.SetFixture("", "!gas200", "198.51.100.0/24")
	// !a4 intentionally returns all three without per-AS origin; bgpq4 mode must NOT use !a4 when RPKI pruning is enabled.
	srv.SetFixture("", "!a4AS-CUST", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")

	nowUnixSec := time.Now().UTC().Unix()
	freshVRPJSON := fmt.Sprintf(`{
		"metadata": {"generated": %d},
		"roas": [
			{"prefix": "192.0.2.0/24", "maxLength": 24, "asn": "AS100", "ta": "arin"},
			{"prefix": "198.51.100.0/24", "maxLength": 24, "asn": "AS100", "ta": "arin"}
		]
	}`, nowUnixSec)

	t.Run("reject hyper with pruning", func(t *testing.T) {

		t.Parallel()
		var out, stderr bytes.Buffer
		code := runWithExitCode(t.Context(), []string{"bgpsieve", "-h", srv.Addr(), "-H", "--rpki-drop-invalid", "--rpki-vrps", writeTempRPKIFile(t, "vrps.json", freshVRPJSON), "AS-CUST"}, emptyEnv, &out, &stderr)
		if code != exitCodeError || out.Len() != 0 || !strings.Contains(stderr.String(), "hyperaggregate") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
		}
	})

	t.Run("vrps_file_prunes_invalid_in_native_and_bgpq4_modes_with_debug_stats", func(t *testing.T) {

		t.Parallel()

		vrpPath := writeTempRPKIFile(t, "vrps.json", freshVRPJSON)

		for _, prog := range []string{"bgpsieve", "bgpq4"} {
			var out, errBuf bytes.Buffer
			code := runWithExitCode(context.Background(), []string{
				prog, "-h", srv.Addr(), "-d",
				"--rpki-vrps", vrpPath, "--rpki-drop-invalid",
				"AS-CUST",
			}, emptyEnv, &out, &errBuf)
			if code != exitCodeOK {
				t.Fatalf("%s: code=%d stderr=%q, want 0", prog, code, errBuf.String())
			}

			got := out.String()
			if !strings.Contains(got, "192.0.2.0/24") || !strings.Contains(got, "203.0.113.0/24") {
				t.Fatalf("%s: expected Valid and NotFound prefixes in:\n%s", prog, got)
			}

			if strings.Contains(got, "198.51.100.0/24") {
				t.Fatalf("%s: expected Invalid prefix 198.51.100.0/24 to be dropped:\n%s", prog, got)
			}

			if !strings.Contains(errBuf.String(), "bgpsieve: rpki: valid=1 notfound=1 dropped_invalid=1") {
				t.Fatalf("%s: stderr missing RPKI debug counts: %q", prog, errBuf.String())
			}
		}
	})

	t.Run("vrps_url_and_slurm_override", func(t *testing.T) {

		t.Parallel()

		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(freshVRPJSON))
		}))
		t.Cleanup(httpSrv.Close)

		// SLURM asserts AS200 is valid for 198.51.100.0/24, saving it from being pruned.
		slurmPath := writeTempRPKIFile(t, "local.slurm", `{
			"slurmVersion": 1,
			"validationOutputFilters": {"prefixFilters": [], "bgpsecFilters": []},
			"locallyAddedAssertions": {
				"prefixAssertions": [
					{"asn": 200, "prefix": "198.51.100.0/24", "maxPrefixLength": 24, "comment": "local override"}
				],
				"bgpsecAssertions": []
			}
		}`)

		var out, errBuf bytes.Buffer
		code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "-h", srv.Addr(),
			"--rpki-vrps", httpSrv.URL,
			"--rpki-slurm", slurmPath,
			"--rpki-drop-invalid",
			"AS-CUST",
		}, emptyEnv, &out, &errBuf)
		if code != exitCodeOK {
			t.Fatalf("code=%d stderr=%q, want 0", code, errBuf.String())
		}

		got := out.String()
		if !strings.Contains(got, "198.51.100.0/24") {
			t.Fatalf("expected SLURM-asserted prefix 198.51.100.0/24 to survive:\n%s", got)
		}
	})

	t.Run("stale_vrps_returns_exit_6_native_and_1_compat", func(t *testing.T) {

		t.Parallel()

		staleUnixSec := time.Now().UTC().Add(-48 * time.Hour).Unix()
		staleJSON := fmt.Sprintf(`{"metadata":{"generated":%d},"roas":[{"prefix":"192.0.2.0/24","maxLength":24,"asn":100}]}`, staleUnixSec)
		stalePath := writeTempRPKIFile(t, "stale.json", staleJSON)

		var out, errBuf bytes.Buffer
		code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "-h", srv.Addr(),
			"--rpki-vrps", stalePath, "--rpki-max-age", "24h", "--rpki-drop-invalid",
			"AS-CUST",
		}, emptyEnv, &out, &errBuf)
		if code != exitCodeRPKIStale {
			t.Fatalf("native stale: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeRPKIStale)
		}

		out.Reset()
		errBuf.Reset()
		code = runWithExitCode(context.Background(), []string{
			"bgpq4", "-h", srv.Addr(),
			"--rpki-vrps", stalePath, "--rpki-max-age", "24h", "--rpki-drop-invalid",
			"AS-CUST",
		}, emptyEnv, &out, &errBuf)
		if code != exitCodeError {
			t.Fatalf("bgpq4 stale: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeError)
		}
	})

	t.Run("unknown_origin_policies_cli", func(t *testing.T) {

		t.Parallel()

		vrpPath := writeTempRPKIFile(t, "vrps.json", freshVRPJSON)

		// Static prefix 198.51.100.0/24 has unknown origin.
		var outKeep, errKeep bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "--rpki-vrps", vrpPath, "--rpki-drop-invalid", "--unknown-origin", "keep",
			"198.51.100.0/24",
		}, emptyEnv, &outKeep, &errKeep); code != exitCodeOK {
			t.Fatalf("keep: code=%d stderr=%q", code, errKeep.String())
		}

		if !strings.Contains(outKeep.String(), "198.51.100.0/24") {
			t.Fatalf("keep should retain static prefix:\n%s", outKeep.String())
		}

		var outDrop, errDrop bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "--rpki-vrps", vrpPath, "--rpki-drop-invalid", "--unknown-origin", "drop",
			"198.51.100.0/24",
		}, emptyEnv, &outDrop, &errDrop); code != exitCodeOK {
			t.Fatalf("drop: code=%d stderr=%q", code, errDrop.String())
		}

		if strings.Contains(outDrop.String(), "198.51.100.0/24") {
			t.Fatalf("drop should remove unknown-origin static prefix:\n%s", outDrop.String())
		}
	})

	t.Run("rpki_irr_source_and_irrd_rpki_aware_crosscheck", func(t *testing.T) {

		t.Parallel()

		// Plain IRR server that also exposes source RPKI pseudo-objects with max-length.
		plainSrv, sErr := irrdtest.NewServer()
		if sErr != nil {
			t.Fatalf("start plain mock irrd: %v", sErr)
		}

		t.Cleanup(func() { _ = plainSrv.Close() })

		plainSrv.SetFixture("", "!iAS-EDGE,1", "AS100", "AS200")
		plainSrv.SetFixture("", "!gas100", "192.0.2.0/24", "198.51.100.0/25")
		plainSrv.SetFixture("", "!gas200", "203.0.113.0/24")

		// RPKI pseudo-objects: 192.0.2.0/24 AS100 max-length 24 (Valid),
		// 198.51.100.0/24 AS100 max-length 24 (makes /25 Invalid!),
		// 203.0.113.0/24 AS100 max-length 24 (makes AS200 Invalid!).
		for _, obj := range []string{
			"route: 192.0.2.0/24\norigin: AS100\nmax-length: 24\nsource: RPKI\n",
			"route: 198.51.100.0/24\norigin: AS100\nmax-length: 24\nsource: RPKI\n",
			"route: 203.0.113.0/24\norigin: AS100\nmax-length: 24\nsource: RPKI\n",
		} {
			if err := plainSrv.SetRouteObject("RPKI", obj); err != nil {
				t.Fatalf("SetRouteObject: %v", err)
			}
		}

		// Simulated RPKI-aware IRRd server that already filters out Invalid routes server-side.
		rpkiAwareSrv, rErr := irrdtest.NewServer()
		if rErr != nil {
			t.Fatalf("start rpki-aware mock irrd: %v", rErr)
		}

		t.Cleanup(func() { _ = rpkiAwareSrv.Close() })

		rpkiAwareSrv.SetFixture("", "!iAS-EDGE,1", "AS100", "AS200")
		rpkiAwareSrv.SetFixture("", "!gas100", "192.0.2.0/24")
		rpkiAwareSrv.SetFixture("", "!gas200")

		var outClientPruned, errClient bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "-h", plainSrv.Addr(),
			"--rpki-irr-source", "--rpki-drop-invalid",
			"AS-EDGE",
		}, emptyEnv, &outClientPruned, &errClient); code != exitCodeOK {
			t.Fatalf("rpki-irr-source: code=%d stderr=%q", code, errClient.String())
		}

		var outServerPruned, errServer bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "-h", rpkiAwareSrv.Addr(),
			"AS-EDGE",
		}, emptyEnv, &outServerPruned, &errServer); code != exitCodeOK {
			t.Fatalf("rpki-aware server: code=%d stderr=%q", code, errServer.String())
		}

		if outClientPruned.String() != outServerPruned.String() {
			t.Fatalf("client RPKI pruning mismatch vs RPKI-aware IRRd:\nclient:\n%s\nserver:\n%s",
				outClientPruned.String(), outServerPruned.String())
		}
	})

	t.Run("flag_validation_errors", func(t *testing.T) {

		t.Parallel()

		cases := []struct {
			name string
			args []string
		}{
			{name: "drop_invalid_without_source", args: []string{"bgpsieve", "--rpki-drop-invalid", "AS100"}},
			{name: "both_vrps_and_irr_source", args: []string{"bgpsieve", "--rpki-vrps", "a.json", "--rpki-irr-source", "AS100"}},
			{name: "invalid_max_age", args: []string{"bgpsieve", "--rpki-max-age", "nope", "AS100"}},
			{name: "zero_max_age", args: []string{"bgpsieve", "--rpki-max-age", "0s", "AS100"}},
			{name: "max_age_with_irr_source", args: []string{"bgpsieve", "--rpki-irr-source", "--rpki-max-age", "1h", "--rpki-drop-invalid", "AS100"}},
			{name: "vrps_without_drop_invalid", args: []string{"bgpsieve", "--rpki-vrps", "a.json", "AS100"}},
			{name: "irr_source_without_drop_invalid", args: []string{"bgpsieve", "--rpki-irr-source", "AS100"}},
			{name: "slurm_without_drop_invalid", args: []string{"bgpsieve", "--rpki-slurm", "s.json", "AS100"}},
			{name: "unknown_origin_without_drop_invalid", args: []string{"bgpsieve", "--unknown-origin", "drop", "AS100"}},
			{name: "max_bytes_without_drop_invalid", args: []string{"bgpsieve", "--rpki-max-bytes", "1024", "AS100"}},
			{name: "max_bytes_not_a_number", args: []string{"bgpsieve", "--rpki-vrps", "a.json", "--rpki-drop-invalid", "--rpki-max-bytes", "1M", "AS100"}},
			{name: "max_bytes_with_irr_source_only", args: []string{"bgpsieve", "--rpki-irr-source", "--rpki-drop-invalid", "--rpki-max-bytes", "1024", "AS100"}},
			{name: "drop_invalid_with_as_path", args: []string{"bgpsieve", "--rpki-irr-source", "--rpki-drop-invalid", "-f", "64500", "AS100"}},
			{name: "drop_invalid_with_as_set", args: []string{"bgpsieve", "--rpki-irr-source", "--rpki-drop-invalid", "-t", "AS100"}},
			{name: "invalid_unknown_origin", args: []string{"bgpsieve", "--unknown-origin", "maybe", "AS100"}},
		}

		for _, test := range cases {
			t.Run(test.name, func(t *testing.T) {

				t.Parallel()

				var out, errBuf bytes.Buffer
				if code := runWithExitCode(context.Background(), test.args, emptyEnv, &out, &errBuf); code != exitCodeError {
					t.Fatalf("args=%v: code=%d stderr=%q, want %d", test.args, code, errBuf.String(), exitCodeError)
				}
			})
		}
	})
}

// TestCLIRPKIVRPURLLoading checks that a VRP URL counts as fresh only when its
// data carries a believable time (the export time in the JSON, or the
// Last-Modified header when the JSON has none), and that a load which can't
// be trusted fails instead of leaving routes unvalidated.
func TestCLIRPKIVRPURLLoading(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("", "!iAS-CUST,1", "AS100")
	srv.SetFixture("", "!gas100", "192.0.2.0/24")

	now := time.Now().UTC()
	const roa = `{"prefix": "192.0.2.0/24", "maxLength": 24, "asn": "AS100"}`
	withMetadata := func(ts time.Time) string {
		return fmt.Sprintf(`{"metadata": {"generated": %d}, "roas": [%s]}`, ts.Unix(), roa)
	}

	cases := []struct {
		name         string
		body         string
		lastModified time.Time
		extraArgs    []string
		status       int
		closed       bool
		wantCode     int
		wantStderr   string
	}{
		{
			name:     "export_time_fresh",
			body:     withMetadata(now),
			wantCode: exitCodeOK,
		},
		{
			name:       "no_time_at_all_is_stale",
			body:       `{"roas": [` + roa + `]}`,
			wantCode:   exitCodeRPKIStale,
			wantStderr: "age is unknown",
		},
		{
			name:         "recent_last_modified_is_fresh",
			body:         `{"roas": [` + roa + `]}`,
			lastModified: now,
			wantCode:     exitCodeOK,
		},
		{
			name:         "old_last_modified_is_stale",
			body:         `{"roas": [` + roa + `]}`,
			lastModified: now.Add(-48 * time.Hour),
			wantCode:     exitCodeRPKIStale,
			wantStderr:   "exceeds max-age",
		},
		{
			name:       "future_export_time_is_stale",
			body:       withMetadata(now.Add(time.Hour)),
			wantCode:   exitCodeRPKIStale,
			wantStderr: "in the future",
		},
		{
			name:       "no_valid_vrps_fails",
			body:       fmt.Sprintf(`{"metadata": {"generated": %d}, "roas": [{"prefix": "nope", "asn": "AS100"}]}`, now.Unix()),
			wantCode:   exitCodeRPKIUnavailable,
			wantStderr: "no valid VRPs among 1 entries",
		},
		{
			name: "malformed_entries_reported",
			body: fmt.Sprintf(`{"metadata": {"generated": %d}, "roas": [%s, {"prefix": "nope", "asn": "AS100"}]}`,
				now.Unix(), roa),
			wantCode:   exitCodeOK,
			wantStderr: "bgpsieve: rpki: skipped 1 malformed VRP entries from http",
		},
		{
			name:       "larger_than_max_bytes_fails",
			body:       withMetadata(now),
			extraArgs:  []string{"--rpki-max-bytes", "16"},
			wantCode:   exitCodeCapExceeded,
			wantStderr: "VRP payload exceeds 16 bytes",
		},
		{
			name:       "http_error_is_not_an_irr_outage",
			body:       withMetadata(now),
			status:     http.StatusInternalServerError,
			wantCode:   exitCodeRPKIUnavailable,
			wantStderr: "unexpected HTTP status 500",
		},
		{
			name:       "unreachable_url_is_not_an_irr_outage",
			closed:     true,
			wantCode:   exitCodeRPKIUnavailable,
			wantStderr: "fetch VRP URL",
		},
		{
			name:       "every_prefix_invalid_has_its_own_message",
			body:       fmt.Sprintf(`{"metadata": {"generated": %d}, "roas": [{"prefix": "192.0.2.0/24", "asn": "AS999"}]}`, now.Unix()),
			extraArgs:  []string{"--fail-on-missing"},
			wantCode:   exitCodeMissing,
			wantStderr: "bgpsieve: all invalid: RPKI pruning dropped all 1 prefixes",
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			httpSrv := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {

				if !test.lastModified.IsZero() {
					writer.Header().Set("Last-Modified", test.lastModified.Format(http.TimeFormat))
				}

				if test.status != 0 {
					writer.WriteHeader(test.status)
				}

				_, _ = writer.Write([]byte(test.body))
			}))
			t.Cleanup(httpSrv.Close)
			if test.closed {
				httpSrv.Close()
			}

			args := append([]string{"bgpsieve", "-h", srv.Addr(), "--rpki-vrps",
				httpSrv.URL + "/private-test-location", "--rpki-drop-invalid"}, test.extraArgs...)
			var out, errBuf bytes.Buffer
			code := runWithExitCode(context.Background(), append(args, "AS-CUST"), emptyEnv, &out, &errBuf)
			if code != test.wantCode {
				t.Fatalf("code = %d, want %d; stderr=%q", code, test.wantCode, errBuf.String())
			}

			if strings.Contains(errBuf.String(), "private-test-location") {
				t.Fatal("private validator location disclosed")
			}

			if !strings.Contains(errBuf.String(), test.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", errBuf.String(), test.wantStderr)
			}
		})
	}
}

func TestIRRRefineRejected(t *testing.T) {

	t.Parallel()
	for _, flag := range []string{"-r", "-R"} {
		t.Run(flag, func(t *testing.T) {

			t.Parallel()
			var out, stderr bytes.Buffer
			args := []string{"bgpsieve", "-h", "127.0.0.1:1", "--rpki-irr-source", "--rpki-drop-invalid", flag, "26", "AS101"}
			code := runWithExitCode(t.Context(), args, emptyEnv, &out, &stderr)
			if code != exitCodeError || out.Len() != 0 || !strings.Contains(stderr.String(), "--rpki-vrps") {
				t.Fatalf("code %d, %s", code, stderr.String())
			}
		})
	}
}

func TestValidatorLocationStaysPrivate(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	for _, source := range []string{server.URL + "/private-test-location?example=fixture", "https://invalid%zz/private-test-location", "/private-test-location/missing.json"} {
		var out, stderr bytes.Buffer
		args := []string{"bgpsieve", "--rpki-vrps", source, "--rpki-drop-invalid", "192.0.2.0/24"}
		code := runWithExitCode(t.Context(), args, emptyEnv, &out, &stderr)
		if code == exitCodeOK || out.Len() != 0 || strings.Contains(stderr.String(), "private-test-location") {
			t.Errorf("source disclosed or silently accepted, code=%d", code)
		}
	}
}
