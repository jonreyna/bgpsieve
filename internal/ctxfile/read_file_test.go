package ctxfile_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/internal/ctxfile"
)

func TestReadFile(t *testing.T) {

	t.Parallel()

	path := filepath.Join(t.TempDir(), "data.txt")
	if err := os.WriteFile(path, []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	errRefused := errors.New("refused")
	cases := []struct {
		name    string
		path    string
		limit   int64
		cancel  bool
		check   func(fs.FileInfo) error
		want    string
		wantErr error
	}{
		{name: "reads_whole_file", path: path, limit: 100, want: "hello\n"},
		{name: "reads_one_byte_past_limit", path: path, limit: 3, want: "hell"},
		{name: "check_sees_open_file", path: path, limit: 100, want: "hello\n", check: func(info fs.FileInfo) error {

			if info.Size() != 6 {
				return errRefused
			}

			return nil
		}},
		{name: "check_error_stops_read", path: path, limit: 100, wantErr: errRefused, check: func(fs.FileInfo) error { return errRefused }},
		{name: "ended_context_returns_its_error", path: path, limit: 100, cancel: true, wantErr: context.Canceled},
		{name: "missing_file", path: path + ".missing", limit: 100, wantErr: fs.ErrNotExist},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			if test.cancel {
				cancel()
			}

			data, info, err := ctxfile.ReadFile(ctx, test.path, test.limit, test.check)
			if !errors.Is(err, test.wantErr) || string(data) != test.want {
				t.Fatalf("ReadFile = %q, %v; want %q, %v", data, err, test.want, test.wantErr)
			}

			if (err == nil) != (info != nil) {
				t.Fatalf("ReadFile info = %v with err %v", info, err)
			}
		})
	}
}

// TestReadFileBlockedOnFIFO is one scenario: a read waiting on a FIFO with no
// data must end when the context does.
func TestReadFileBlockedOnFIFO(t *testing.T) {

	t.Parallel()

	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}

	// Holding the FIFO open read-write lets ReadFile open it without a writer.
	hold, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open FIFO read-write: %v", err)
	}

	defer func() { _ = hold.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, _, readErr := ctxfile.ReadFile(ctx, path, 100, nil)
		done <- readErr
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ReadFile error = %v, want context.DeadlineExceeded", err)
		}

	case <-time.After(10 * time.Second):
		t.Fatal("read blocked on the FIFO after the context ended")
	}
}
