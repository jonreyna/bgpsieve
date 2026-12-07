package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func emptyEnv(string) string { return "" }

func runWithExitCode(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	return exitCodeFromError(run(ctx, args, getenv, stdout, stderr), stderr)
}

func TestCLIBundledFlagsAndEndToEnd(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("RIPE", "!iAS-ELTEL,1", "AS20597", "AS196618")
	srv.SetFixture("RIPE", "!iAS-ELTEL", "AS20597", "AS-BAD")
	srv.SetFixture("RIPE", "!iAS-BAD", "AS64500")
	srv.SetFixture("RIPE", "!gas20597", "81.9.0.0/22", "81.9.0.0/24", "81.9.1.0/24", "10.0.0.0/24")
	srv.SetFixture("RIPE", "!gas196618", "81.9.2.0/24")

	t.Run("bundled_juniper_eacl_match_and_env_sources", func(t *testing.T) {

		t.Parallel()

		var stdout, stderr bytes.Buffer
		env := func(k string) string {

			if k == "IRRD_SOURCES" {
				return "RIPE"
			}

			return ""
		}

		code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "-h", srv.Addr(), "-AJEl", "eltel/specifics",
			"-M", `community blackhole;\n    protocol bgp`,
			"--strip-bogons",
			"AS-ELTEL", "EXCEPT", "AS-BAD",
		}, env, &stdout, &stderr)

		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
		}

		out := stdout.String()
		if !strings.Contains(out, "term specifics {") ||
			!strings.Contains(out, "community blackhole;\n    protocol bgp;") ||
			!strings.Contains(out, "route-filter 81.9.0.0/22 exact;") ||
			!strings.Contains(out, "route-filter 81.9.0.0/23 prefix-length-range /24-/24;") ||
			strings.Contains(out, "10.0.0.0/24") {
			t.Fatalf("unexpected CLI output:\n%s", out)
		}
	})

	t.Run("bundled_aspath_f0_and_debug", func(t *testing.T) {

		t.Parallel()

		var stdout, stderr bytes.Buffer
		code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "-h", srv.Addr(), "-S", "RIPE", "-J3dd", "-f0", "-l", "RS", "AS-ELTEL",
		}, emptyEnv, &stdout, &stderr)

		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
		}

		if !strings.Contains(stdout.String(), `as-path a0 "^.*(20597|196618)$";`) {
			t.Fatalf("unexpected stdout:\n%s", stdout.String())
		}

		if !strings.Contains(stderr.String(), "expansion completed") {
			t.Fatalf("expected debug log on stderr, got %q", stderr.String())
		}
	})

	t.Run("help_and_version_attribution", func(t *testing.T) {

		t.Parallel()

		var out, errBuf bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "--help"}, emptyEnv, &out, &errBuf); code != 0 {
			t.Fatalf("--help code = %d", code)
		}

		if !strings.Contains(out.String(), "Alexandre Snarskii") {
			t.Fatalf("--help missing attribution:\n%s", out.String())
		}

		out.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "--version"}, emptyEnv, &out, &errBuf); code != 0 {
			t.Fatalf("--version code = %d", code)
		}

		if !strings.Contains(out.String(), "Alexandre Snarskii") {
			t.Fatalf("--version missing attribution:\n%s", out.String())
		}
	})

	t.Run("template_dir_plugin_via_cli", func(t *testing.T) {

		t.Parallel()

		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "mini.tmpl"), []byte("{{ .Name }}:{{ range .Entries }} {{ .Prefix }}{{ end }}\n"), 0o600); err != nil {
			t.Fatalf("write template: %v", err)
		}

		var out, errBuf bytes.Buffer
		code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "--template-dir", dir, "--vendor", "template:mini", "-l", "DEMO", "192.0.2.0/24",
		}, emptyEnv, &out, &errBuf)

		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %q", code, errBuf.String())
		}

		if out.String() != "DEMO: 192.0.2.0/24\n" {
			t.Fatalf("stdout = %q, want %q", out.String(), "DEMO: 192.0.2.0/24\n")
		}
	})

	t.Run("source_pin_isolation_with_default_sources", func(t *testing.T) {

		t.Parallel()

		// RIPE::AS-SHARED resolves AS-SET from RIPE, while member routes must
		// use the default -S RADB source rather than bleeding RIPE across batches.
		srv.SetFixture("RIPE", "!iAS-SHARED,1", "AS100")
		srv.SetFixture("RIPE", "!gas100", "81.9.0.0/24")
		srv.SetFixture("RADB", "!gas100", "203.0.113.0/24")

		var stdout, stderr bytes.Buffer
		code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "-h", srv.Addr(), "-S", "RADB", "RIPE::AS-SHARED",
		}, emptyEnv, &stdout, &stderr)

		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
		}

		out := stdout.String()
		if !strings.Contains(out, "permit 203.0.113.0/24") || strings.Contains(out, "81.9.0.0/24") {
			t.Fatalf("source pin leaked across batches:\n%s", out)
		}
	})

	t.Run("asn_flags_last_wins_in_cli_order", func(t *testing.T) {

		t.Parallel()

		var stdout, stderr bytes.Buffer
		code := runWithExitCode(context.Background(), []string{
			"bgpsieve", "-h", srv.Addr(), "-Jf", "100", "-a", "200", "AS100", "AS200",
		}, emptyEnv, &stdout, &stderr)

		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
		}

		if !strings.Contains(stdout.String(), `"^200(200)*$"`) {
			t.Fatalf("expected -a 200 after -f 100 to override ASNumber:\n%s", stdout.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = runWithExitCode(context.Background(), []string{
			"bgpsieve", "-h", srv.Addr(), "-a", "200", "-Jf", "100", "AS100", "AS200",
		}, emptyEnv, &stdout, &stderr)

		if code != 0 {
			t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
		}

		if !strings.Contains(stdout.String(), `"^100(100)*$"`) {
			t.Fatalf("expected -f 100 after -a 200 to override ASNumber:\n%s", stdout.String())
		}
	})

	t.Run("epipe_exits_cleanly_zero", func(t *testing.T) {

		t.Parallel()

		var stderr bytes.Buffer
		code := runWithExitCode(context.Background(), []string{"bgpsieve", "192.0.2.0/24"}, emptyEnv, epipeWriter{}, &stderr)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("EPIPE exit code=%d stderr=%q, want 0 and empty", code, stderr.String())
		}
	})

	t.Run("error_cases_exit_1", func(t *testing.T) {

		t.Parallel()

		badInvocations := [][]string{
			{"bgpsieve"},
			{"bgpsieve", "-J", "-b", "192.0.2.0/24"},
			{"bgpsieve", "-E", "-P", "192.0.2.0/24"},
			{"bgpsieve", "-4", "-6", "192.0.2.0/24"},
			{"bgpsieve", "-A", "-H", "192.0.2.0/24"},
			{"bgpsieve", "-a", "0", "192.0.2.0/24"},
			{"bgpsieve", "-G", "0", "AS100"},
			{"bgpsieve", "-f", "bad", "AS100"},
			{"bgpsieve", "-L", "0", "AS-A"},
			{"bgpsieve", "-m", "0", "192.0.2.0/24"},
			{"bgpsieve", "-r", "0", "192.0.2.0/24"},
			{"bgpsieve", "-R", "0", "192.0.2.0/24"},
			{"bgpsieve", "-W", "-1", "AS100"},
			{"bgpsieve", "-JE", "-M", `bad\x`, "192.0.2.0/24"},
			{"bgpsieve", "-S", "RIPE\nBAD", "AS-A"},
			{"bgpsieve", "-h", "", "192.0.2.0/24"},
			{"bgpsieve", "--template-dir", "/nonexistent-bgpsieve-dir", "192.0.2.0/24"},
			{"bgpsieve", "--timeout", "0s", "192.0.2.0/24"},
			{"bgpsieve", "--timeout", "bad", "192.0.2.0/24"},
			{"bgpsieve", "--unknown-flag", "192.0.2.0/24"},
		}

		for _, inv := range badInvocations {
			var out, errBuf bytes.Buffer
			if code := runWithExitCode(context.Background(), inv, emptyEnv, &out, &errBuf); code != 1 || errBuf.Len() == 0 {
				t.Errorf("args %v: code=%d stderr=%q, want 1 and error message", inv, code, errBuf.String())
			}
		}
	})
}

type epipeWriter struct{}

func (epipeWriter) Write([]byte) (int, error) {
	return 0, errors.Join(syscall.EPIPE)
}
