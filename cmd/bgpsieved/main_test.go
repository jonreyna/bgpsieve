package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func emptyEnv(string) string { return "" }

func TestDaemonCLIModesAndGracefulShutdown(t *testing.T) {

	t.Parallel()

	t.Run("version_attribution", func(t *testing.T) {

		t.Parallel()

		var out, errBuf bytes.Buffer
		if err := run(context.Background(), []string{"--version"}, emptyEnv, &out, &errBuf); err != nil {
			t.Fatalf("--version err=%v stderr=%q", err, errBuf.String())
		}

		if !strings.Contains(out.String(), "Alexandre Snarskii") {
			t.Fatalf("--version missing attribution: %q", out.String())
		}
	})

	t.Run("validate_and_print_config_redaction", func(t *testing.T) {

		t.Parallel()

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "bgpsieved.yaml")
		if err := os.WriteFile(cfgPath, []byte("logging:\n  level: debug\nsecurity:\n  admin_token: top-secret-xyz\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		var out, errBuf bytes.Buffer
		if err := run(context.Background(), []string{"--config", cfgPath, "--validate-config"}, emptyEnv, &out, &errBuf); err != nil {
			t.Fatalf("--validate-config err=%v stderr=%q", err, errBuf.String())
		}

		if !strings.Contains(out.String(), cfgPath) {
			t.Fatalf("--validate-config output missing source: %q", out.String())
		}

		out.Reset()
		errBuf.Reset()
		if err := run(context.Background(), []string{"--config", cfgPath, "--print-config"}, emptyEnv, &out, &errBuf); err != nil {
			t.Fatalf("--print-config err=%v stderr=%q", err, errBuf.String())
		}

		if strings.Contains(out.String(), "top-secret-xyz") || !strings.Contains(out.String(), "admin_token: REDACTED") {
			t.Fatalf("--print-config failed redaction:\n%s", out.String())
		}
	})

	t.Run("serve_ephemeral_ports_and_cancel_shutdown", func(t *testing.T) {

		t.Parallel()

		ctx, cancel := context.WithCancel(context.Background())
		var out, errBuf bytes.Buffer
		done := make(chan error, 1)
		go func() {

			done <- run(ctx, []string{
				"--listen", "127.0.0.1:0",
				"--metrics-listen", "127.0.0.1:0",
				"--backend", "local=127.0.0.1:43",
				"--default-backend", "local",
				"--log-level", "info",
				"--log-format", "json",
				"--enable-ui=false",
				"--public-polite-mode=true",
			}, emptyEnv, &out, &errBuf)
		}()

		time.Sleep(150 * time.Millisecond)
		cancel()

		if err := <-done; err != nil {
			t.Fatalf("serve error=%v logs=%s", err, errBuf.String())
		}

		logs := errBuf.String()
		if !strings.Contains(logs, `"msg":"config loaded"`) || !strings.Contains(logs, `"msg":"server started"`) || !strings.Contains(logs, `"msg":"server stopped"`) {
			t.Fatalf("expected completed lifecycle logs, got:\n%s", logs)
		}
	})

	t.Run("error_cases_exit_1", func(t *testing.T) {

		t.Parallel()

		for _, args := range [][]string{
			{"--unknown-flag"},
			{"--config", "/nonexistent-bgpsieved.yaml"},
			{"--backend", "bad-backend"},
			{"--log-level", "bogus", "--validate-config"},
		} {
			var out, errBuf bytes.Buffer
			if err := run(context.Background(), args, emptyEnv, &out, &errBuf); err == nil {
				t.Errorf("args %v: expected error, got nil (stderr=%q)", args, errBuf.String())
			}
		}
	})
}
