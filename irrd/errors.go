package irrd

import "errors"

var (
	// ErrCircuitOpen indicates that the outbound politeness circuit breaker for
	// the target IRRd backend is open and rejecting requests during cool-down.
	ErrCircuitOpen = errors.New("circuit open")

	// ErrNoData indicates that IRRd replied with code 'C' (command succeeded
	// with zero returned records).
	ErrNoData = errors.New("no data")

	// ErrKeyNotFound indicates that IRRd replied with code 'D' (requested key
	// was not found in the configured IRR sources).
	ErrKeyNotFound = errors.New("key not found")

	// ErrPayloadTooLarge indicates that an IRRd 'A<len>' reply declared a
	// payload size exceeding the configured maximum byte limit.
	ErrPayloadTooLarge = errors.New("payload too large")

	// ErrInvalidCommand indicates that a command or handshake parameter
	// contains forbidden control characters (such as CR or LF) or is empty.
	ErrInvalidCommand = errors.New("invalid command")

	// ErrInvalidSource indicates that IRRd rejected the requested source list
	// sent via the !s handshake command.
	ErrInvalidSource = errors.New("invalid source")

	// ErrMalformedReply indicates that the IRRd server sent an unparseable or
	// unexpected protocol frame, desynchronizing the stream.
	ErrMalformedReply = errors.New("malformed reply")

	// ErrPoolClosed indicates that a query was attempted against a closed [Pool].
	ErrPoolClosed = errors.New("pool closed")

	// ErrExcludeUnsupported indicates that the IRRd server rejected a !e set
	// exclusion command (older IRRd versions prior to 4.4).
	ErrExcludeUnsupported = errors.New("exclude unsupported")
)
