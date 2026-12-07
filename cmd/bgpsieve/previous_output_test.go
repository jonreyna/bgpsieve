package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestRunPreviousFileHandling(t *testing.T) {

	t.Parallel()

	const current = "no ip prefix-list CUST\nip prefix-list CUST permit 192.0.2.0/24\nip prefix-list CUST permit 198.51.100.0/24\n"

	cases := []struct {
		name       string
		setup      func(t *testing.T, path string)
		wantCode   int
		wantStderr string
	}{
		{
			name:       "missing_file_compares_as_empty",
			setup:      func(*testing.T, string) {},
			wantCode:   exitCodeChanged,
			wantStderr: "not found, compared as empty: +3 -0 lines",
		},
		{
			name:       "same_lines_in_new_order_are_reordered",
			setup:      writePrevious("no ip prefix-list CUST\nip prefix-list CUST permit 198.51.100.0/24\nip prefix-list CUST permit 192.0.2.0/24\n"),
			wantCode:   exitCodeChanged,
			wantStderr: "+0 -0 lines, reordered",
		},
		{
			name:       "unchanged_file",
			setup:      writePrevious(current),
			wantCode:   exitCodeOK,
			wantStderr: "+0 -0 lines\n",
		},
		{
			name: "directory_refused",
			setup: func(t *testing.T, path string) {

				t.Helper()

				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
			},
			wantCode:   exitCodeError,
			wantStderr: "not a regular file",
		},
		{
			name: "fifo_refused",
			setup: func(t *testing.T, path string) {

				t.Helper()

				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Skipf("mkfifo: %v", err)
				}
			},
			wantCode:   exitCodeError,
			wantStderr: "not a regular file",
		},
		{
			name: "oversized_file_refused",
			setup: func(t *testing.T, path string) {

				t.Helper()

				file, err := os.Create(path)
				if err != nil {
					t.Fatalf("create: %v", err)
				}

				// A sparse file, so the test writes almost nothing.
				if err := file.Truncate(maxPreviousBytes + 1); err != nil {
					t.Fatalf("truncate: %v", err)
				}

				if err := file.Close(); err != nil {
					t.Fatalf("close: %v", err)
				}
			},
			wantCode:   exitCodeError,
			wantStderr: "larger than 268435456 bytes",
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			path := filepath.Join(t.TempDir(), "prev.txt")
			test.setup(t, path)

			var out, errBuf bytes.Buffer
			args := []string{"bgpsieve", "-l", "CUST", "--previous", path, "192.0.2.0/24", "198.51.100.0/24"}
			code := runWithExitCode(context.Background(), args, emptyEnv, &out, &errBuf)
			if code != test.wantCode || !strings.Contains(errBuf.String(), test.wantStderr) {
				t.Fatalf("code=%d stderr=%q; want %d with %q", code, errBuf.String(), test.wantCode, test.wantStderr)
			}

			if test.wantCode != exitCodeError && out.String() != current {
				t.Fatalf("stdout = %q, want %q", out.String(), current)
			}
		})
	}
}

func writePrevious(content string) func(t *testing.T, path string) {

	return func(t *testing.T, path string) {

		t.Helper()

		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write previous file: %v", err)
		}
	}
}
