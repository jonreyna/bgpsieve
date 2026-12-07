package ctxfile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// chunkSize is how much ReadFile reads between context checks.
const chunkSize = 64 << 10

// ReadFile reads path whole. It calls check, when not nil, with the open
// file's info before reading, and fails with check's error. It reads at most
// limit+1 bytes, so a caller can tell a file over limit by len(data) > limit.
// When ctx ends, ReadFile returns ctx's error, closing the file to end a read
// blocked on it.
func ReadFile(
	ctx context.Context,
	path string,
	limit int64,
	check func(fs.FileInfo) error,
) ([]byte, fs.FileInfo, error) {

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, ctxErr
	}

	file, err := os.Open(path) //nolint:gosec // G304: callers pass paths the operator named.
	if err != nil {
		return nil, nil, fmt.Errorf("open %q: %w", path, err)
	}

	//nolint:errcheck,gosec // G104: ReadFile then returns ctx's error, so the close error is moot.
	stop := context.AfterFunc(ctx, func() { _ = file.Close() })

	info, err := file.Stat()
	if err == nil && check != nil {
		err = check(info)
	}

	var data []byte
	if err == nil {
		data, err = readAll(ctx, file, limit)
	}

	// When stop reports false, ctx's end has already closed f.
	stopped := stop()
	if stopped {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}

	if ctxErr := ctx.Err(); ctxErr != nil && (err != nil || !stopped) {
		return nil, nil, ctxErr
	}

	if err != nil {
		return nil, nil, err
	}

	return data, info, nil
}

func readAll(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {

	var buf bytes.Buffer
	lrVal := io.LimitReader(r, limit+1)
	chunk := make([]byte, chunkSize)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		n, err := lrVal.Read(chunk)
		buf.Write(chunk[:n])
		if errors.Is(err, io.EOF) {
			return buf.Bytes(), nil
		}

		if err != nil {
			return nil, fmt.Errorf("read file: %w", err)
		}
	}
}
