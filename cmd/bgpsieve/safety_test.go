package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestSafetyFlagsAndExitCodes(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("", "!iAS-DEMO,1", "AS100", "AS200", "AS300")
	srv.SetFixture("", "!iAS-DEMO", "AS100", "AS200", "AS300")
	srv.SetFixture("", "!iAS-EMPTY,1")
	srv.SetFixture("", "!iAS-EMPTY")
	srv.SetFixture("", "!gas100", "192.0.2.0/24")
	srv.SetFixture("", "!gas200", "198.51.100.0/24")
	srv.SetFixture("", "!gas300", "203.0.113.0/24")

	t.Run("fail_on_missing_returns_exit_4_in_native_and_1_in_compat", func(t *testing.T) {

		t.Parallel()

		for _, root := range []string{"AS101", "AS-EMPTY", "RIPE::AS101"} {
			var stdout, stderr bytes.Buffer
			args := []string{"bgpsieve", "-h", srv.Addr(), "--fail-on-missing", "AS-DEMO", root}
			if code := runWithExitCode(t.Context(), args, emptyEnv, &stdout, &stderr); code != exitCodeMissing || stdout.Len() != 0 {
				t.Errorf("root %s returned %d, %s", root, code, stdout.String())
			}
		}

		// Without --fail-on-missing, missing set still exits 0.
		var out, errBuf bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-h", srv.Addr(), "AS-DOES-NOT-EXIST"}, emptyEnv, &out, &errBuf); code != exitCodeOK {
			t.Fatalf("without flag: code=%d stderr=%q, want 0", code, errBuf.String())
		}

		// Missing set with --fail-on-missing -> exit 4 in native mode.
		out.Reset()
		errBuf.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-h", srv.Addr(), "--fail-on-missing", "AS-DOES-NOT-EXIST"}, emptyEnv, &out, &errBuf); code != exitCodeMissing {
			t.Fatalf("missing set native: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeMissing)
		}

		// Mixed existing + missing set -> exit 4 in native mode.
		out.Reset()
		errBuf.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-h", srv.Addr(), "--fail-on-missing", "AS-DEMO", "AS-DOES-NOT-EXIST"}, emptyEnv, &out, &errBuf); code != exitCodeMissing {
			t.Fatalf("partial missing native: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeMissing)
		}

		// Empty existing set -> exit 4 in native mode.
		out.Reset()
		errBuf.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-h", srv.Addr(), "--fail-on-missing", "AS-EMPTY"}, emptyEnv, &out, &errBuf); code != exitCodeMissing {
			t.Fatalf("empty set native: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeMissing)
		}

		// Missing set in bgpq4 compat mode -> exit 1.
		out.Reset()
		errBuf.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpq4", "-h", srv.Addr(), "--fail-on-missing", "AS-DOES-NOT-EXIST"}, emptyEnv, &out, &errBuf); code != exitCodeError {
			t.Fatalf("missing set bgpq4: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeError)
		}
	})

	t.Run("cap_exceeded_returns_exit_5_in_native_and_1_in_compat", func(t *testing.T) {

		t.Parallel()

		var out, errBuf bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "--max-prefixes", "1", "192.0.2.0/24", "198.51.100.0/24"}, emptyEnv, &out, &errBuf); code != exitCodeCapExceeded {
			t.Fatalf("--max-prefixes native: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeCapExceeded)
		}

		out.Reset()
		errBuf.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-h", srv.Addr(), "--max-asns", "2", "AS-DEMO"}, emptyEnv, &out, &errBuf); code != exitCodeCapExceeded {
			t.Fatalf("--max-asns native: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeCapExceeded)
		}

		out.Reset()
		errBuf.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-h", srv.Addr(), "--max-asns", "3", "AS-DEMO"}, emptyEnv, &out, &errBuf); code != exitCodeOK {
			t.Fatalf("--max-asns within cap: code=%d stderr=%q, want 0", code, errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpq4", "-h", srv.Addr(), "--max-asns", "2", "AS-DEMO"}, emptyEnv, &out, &errBuf); code != exitCodeError {
			t.Fatalf("--max-asns bgpq4: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeError)
		}
	})

	t.Run("timeout_and_unreachable_return_exit_2_in_native_and_1_in_compat", func(t *testing.T) {

		t.Parallel()

		slowSrv, sErr := irrdtest.NewServer()
		if sErr != nil {
			t.Fatalf("start slow mock irrd: %v", sErr)
		}

		t.Cleanup(func() { _ = slowSrv.Close() })
		slowSrv.SetFixture("", "!iAS-SLOW,1", "AS100")
		slowSrv.SetFixture("", "!gas100", "192.0.2.0/24")
		slowSrv.SetFaults(irrdtest.FaultConfig{PipelineDelay: 250 * time.Millisecond})

		var out, errBuf bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-h", slowSrv.Addr(), "--timeout", "25ms", "AS-SLOW"}, emptyEnv, &out, &errBuf); code != exitCodeIRRUnreachable {
			t.Fatalf("--timeout native: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeIRRUnreachable)
		}

		out.Reset()
		errBuf.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpq4", "-h", slowSrv.Addr(), "--timeout", "25ms", "AS-SLOW"}, emptyEnv, &out, &errBuf); code != exitCodeError {
			t.Fatalf("--timeout bgpq4: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeError)
		}

		// Allocate and immediately close a loopback listener so the port refuses connections.
		listener, lErr := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("listen temp port: %v", lErr)
		}

		deadAddr := listener.Addr().String()
		_ = listener.Close()

		out.Reset()
		errBuf.Reset()
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-h", deadAddr, "AS-DEMO"}, emptyEnv, &out, &errBuf); code != exitCodeIRRUnreachable {
			t.Fatalf("unreachable native: code=%d stderr=%q, want %d", code, errBuf.String(), exitCodeIRRUnreachable)
		}
	})

	t.Run("no_delete_omits_leading_delete_line", func(t *testing.T) {

		t.Parallel()

		var out, errBuf bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "--no-delete", "-l", "CUST", "192.0.2.0/24"}, emptyEnv, &out, &errBuf); code != exitCodeOK {
			t.Fatalf("--no-delete: code=%d stderr=%q", code, errBuf.String())
		}

		if strings.Contains(out.String(), "no ip prefix-list") || !strings.Contains(out.String(), "ip prefix-list CUST permit 192.0.2.0/24") {
			t.Fatalf("unexpected --no-delete output:\n%s", out.String())
		}
	})

	t.Run("previous_diff_exits_0_when_unchanged_and_3_when_changed", func(t *testing.T) {

		t.Parallel()

		prevPath := filepath.Join(t.TempDir(), "prev.txt")

		var firstOut, firstErr bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-l", "CUST", "192.0.2.0/24"}, emptyEnv, &firstOut, &firstErr); code != exitCodeOK {
			t.Fatalf("initial run failed: code=%d stderr=%q", code, firstErr.String())
		}

		if err := os.WriteFile(prevPath, firstOut.Bytes(), 0o600); err != nil {
			t.Fatalf("write prev file: %v", err)
		}

		// Identical output -> exit 0, +0 -0 lines.
		var sameOut, sameErr bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{"bgpsieve", "-l", "CUST", "--previous", prevPath, "192.0.2.0/24"}, emptyEnv, &sameOut, &sameErr); code != exitCodeOK {
			t.Fatalf("unchanged --previous: code=%d stderr=%q, want 0", code, sameErr.String())
		}

		if sameOut.String() != firstOut.String() {
			t.Fatal("unchanged --previous stdout mismatch")
		}

		if !strings.Contains(sameErr.String(), "+0 -0 lines") {
			t.Fatalf("expected +0 -0 lines on stderr, got %q", sameErr.String())
		}

		// Changed output -> exit 3, +1 -0 lines (also works in bgpq4 mode).
		var diffOut, diffErr bytes.Buffer
		if code := runWithExitCode(context.Background(), []string{"bgpq4", "-l", "CUST", "--previous", prevPath, "192.0.2.0/24", "198.51.100.0/24"}, emptyEnv, &diffOut, &diffErr); code != exitCodeChanged {
			t.Fatalf("changed --previous: code=%d stderr=%q, want %d", code, diffErr.String(), exitCodeChanged)
		}

		if !strings.Contains(diffOut.String(), "198.51.100.0/24") {
			t.Fatalf("changed --previous stdout missing new prefix:\n%s", diffOut.String())
		}

		if !strings.Contains(diffErr.String(), "+1 -0 lines") {
			t.Fatalf("expected +1 -0 lines on stderr, got %q", diffErr.String())
		}
	})
}
