package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/jonreyna/bgpsieve/internal/ctxfile"
)

// maxPreviousBytes caps the --previous file, which is read whole to compare
// with the new output.
const maxPreviousBytes = 256 << 20

// previousOutput is the --previous file, read for comparison with the new
// output.
type previousOutput struct {
	// path is the file named by --previous.
	path string
	// data is the file's content; nil when it doesn't exist.
	data []byte
	// missing is set when the file doesn't exist, as on a first run. It then
	// compares as empty.
	missing bool
}

// readPreviousOutput reads the --previous file. Anything but a regular file
// is refused, since a FIFO or device could block or never end; reading stops
// when ctx ends, so --timeout covers it.
func readPreviousOutput(ctx context.Context, path string) (*previousOutput, error) {

	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &previousOutput{path: path, missing: true}, nil
	}

	if err != nil {
		return nil, fmt.Errorf("stat previous file %q: %w", path, err)
	}

	if checkErr := checkPreviousFileInfo(info); checkErr != nil {
		return nil, checkErr
	}

	// ReadFile checks the open file again, in case the path changed.
	data, _, err := ctxfile.ReadFile(ctx, path, maxPreviousBytes, checkPreviousFileInfo)
	if err != nil {
		return nil, err
	}

	if len(data) > maxPreviousBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", errInvalidPreviousFile, maxPreviousBytes)
	}

	return &previousOutput{path: path, data: data}, nil
}

func checkPreviousFileInfo(info fs.FileInfo) error {

	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file (mode %s)", errInvalidPreviousFile, info.Mode().Type())
	}

	if info.Size() > maxPreviousBytes {
		return fmt.Errorf("%w: larger than %d bytes", errInvalidPreviousFile, maxPreviousBytes)
	}

	return nil
}

// report writes how the new output compares with the previous file to
// stderr and reports whether it changed. Lines are compared as a multiset,
// so output whose lines only moved shows +0 -0 and is called reordered.
func (previous *previousOutput) report(stderr io.Writer, current []byte) bool {

	changed, added, removed := diffOutput(previous.data, current)
	switch {
	case previous.missing:
		//nolint:errcheck // best-effort stderr diff report
		_, _ = fmt.Fprintf(
			stderr, "bgpsieve: %s: not found, compared as empty: +%d -%d lines\n", previous.path, added, removed,
		)

	case changed && added == 0 && removed == 0:
		//nolint:errcheck // best-effort stderr diff report
		_, _ = fmt.Fprintf(stderr, "bgpsieve: %s: +0 -0 lines, reordered\n", previous.path)

	default:
		//nolint:errcheck // best-effort stderr diff report
		_, _ = fmt.Fprintf(stderr, "bgpsieve: %s: +%d -%d lines\n", previous.path, added, removed)
	}

	return changed
}
