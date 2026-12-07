package rpki

import "errors"

var (
	// ErrStaleData indicates that a VRP dataset is older than the configured
	// maximum age.
	ErrStaleData = errors.New("stale data")
	// ErrInvalidVRP indicates that a VRP JSON document could not be parsed.
	ErrInvalidVRP = errors.New("invalid vrp")
	// ErrInvalidSLURM indicates that an RFC 8416 SLURM document is malformed or
	// uses an unsupported version.
	ErrInvalidSLURM = errors.New("invalid slurm")
	// ErrPayloadTooLarge indicates that a VRP or SLURM input exceeded the
	// configured maximum byte limit.
	ErrPayloadTooLarge = errors.New("payload too large")
	// ErrTooManyVRPs indicates that a VRP dataset exceeded the configured entry
	// cap.
	ErrTooManyVRPs = errors.New("too many vrps")
)
