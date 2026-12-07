package main

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/radix"
	"github.com/jonreyna/bgpsieve/rpki"
)

const (
	exitCodeOK              = 0
	exitCodeError           = 1
	exitCodeIRRUnreachable  = 2
	exitCodeChanged         = 3
	exitCodeMissing         = 4
	exitCodeCapExceeded     = 5
	exitCodeRPKIStale       = 6
	exitCodeRPKIUnavailable = 7
)

func exitCodeForError(compat bgpsieve.Compat, err error) int {

	if err == nil {
		return exitCodeOK
	}

	// Legacy bgpq3/bgpq4 compatibility modes return exit code 1 on errors so
	// scripts checking specifically for non-zero / 1 see familiar behavior.
	if compat != "" && compat != bgpsieve.CompatNative {
		return exitCodeError
	}

	switch {
	case errors.Is(err, rpki.ErrStaleData):
		return exitCodeRPKIStale

	case errors.Is(err, bgpsieve.ErrObjectMissing) || errors.Is(err, bgpsieve.ErrAllInvalid):
		return exitCodeMissing

	case isCapExceededError(err):
		return exitCodeCapExceeded

	case isIRRUnreachableError(err):
		return exitCodeIRRUnreachable

	default:
		return exitCodeError
	}
}

// exitCodeForRPKILoad maps a failure to load the --rpki-vrps or --rpki-slurm
// input. Stale data and size caps keep their own codes; anything else, such
// as an unreachable URL, exits 7 so it isn't mistaken for an IRR outage.
func exitCodeForRPKILoad(compat bgpsieve.Compat, err error) int {

	code := exitCodeForError(compat, err)
	if compat != "" && compat != bgpsieve.CompatNative {
		return code
	}

	if code == exitCodeRPKIStale || code == exitCodeCapExceeded {
		return code
	}

	return exitCodeRPKIUnavailable
}

func isCapExceededError(err error) bool {

	return errors.Is(err, bgpsieve.ErrPrefixLimitExceeded) ||
		errors.Is(err, expander.ErrTooManyASNs) ||
		errors.Is(err, radix.ErrRangeTooLarge) ||
		errors.Is(err, irrd.ErrPayloadTooLarge) ||
		errors.Is(err, format.ErrOutputLimitExceeded) ||
		errors.Is(err, rpki.ErrPayloadTooLarge) ||
		errors.Is(err, rpki.ErrTooManyVRPs)
}

func isIRRUnreachableError(err error) bool {

	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, irrd.ErrCircuitOpen) ||
		errors.Is(err, irrd.ErrMalformedReply) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) {
		return true
	}

	var netErr net.Error
	return errors.As(err, &netErr)
}
