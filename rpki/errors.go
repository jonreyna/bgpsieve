package rpki

import "errors"

var (
	// ErrStaleData indicates that a VRP dataset is older than the configured
	// maximum age.
	ErrStaleData = errors.New("rpki: VRP data is stale")
	// ErrInvalidVRP indicates that a VRP JSON document could not be parsed.
	ErrInvalidVRP = errors.New("rpki: invalid VRP payload")
	// ErrInvalidSLURM indicates that an RFC 8416 SLURM document is malformed or
	// uses an unsupported version.
	ErrInvalidSLURM = errors.New("rpki: invalid SLURM payload")
	// ErrPayloadTooLarge indicates that a VRP or SLURM input exceeded the
	// configured maximum byte limit.
	ErrPayloadTooLarge = errors.New("rpki: payload exceeds size limit")
	// ErrTooManyVRPs indicates that a VRP dataset exceeded the configured entry
	// cap.
	ErrTooManyVRPs = errors.New("rpki: VRP count exceeds limit")
)
