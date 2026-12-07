package main

import (
	"errors"
	"fmt"
	"io"
)

type errorExit struct {
	code int
	err  error
}

// Error returns the underlying failure message, or empty when exit carries only a status code.
func (exit *errorExit) Error() string {

	if exit.err == nil {
		return ""
	}

	return exit.err.Error()
}

// Unwrap returns the wrapped error, if any.
func (exit *errorExit) Unwrap() error {
	return exit.err
}

func errorWithCode(code int, err error) error {
	return &errorExit{code: code, err: err}
}

func exitCodeFromError(err error, stderr io.Writer) int {

	if err == nil {
		return exitCodeOK
	}

	if exit, ok := errors.AsType[*errorExit](err); ok {
		if exit.err != nil {
			_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", exit.err) //nolint:errcheck // best-effort CLI error output
		}

		return exit.code
	}

	_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", err) //nolint:errcheck // best-effort CLI error output
	return exitCodeError
}
