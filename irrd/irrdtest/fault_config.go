package irrdtest

import "time"

// FaultConfig configures adversarial network and protocol faults injected by
// a mock IRRd [Server].
type FaultConfig struct {
	// ChunkSize splits every TCP write into chunks of at most ChunkSize bytes
	// when > 0 (for example, 1 to stress partial-read protocol framing).
	ChunkSize int
	// PipelineDelay sleeps for this duration before writing each query reply.
	PipelineDelay time.Duration
	// InjectMalformedA replaces normal 'A' responses with this raw wire string
	// when non-empty (for example, "A999999999999\n" or "A-5\n").
	InjectMalformedA string
	// DropMidPayload closes the TCP connection halfway through sending an 'A'
	// payload when true.
	DropMidPayload bool
	// ExtraSpaces pads 'A' payloads with leading, repeated, and trailing ASCII
	// spaces to exercise tolerant whitespace tokenization.
	ExtraSpaces bool
	// ErrorReplies maps an exact IRRd command (such as "!gas64500") to a raw
	// single-line reply (such as "C", "D", "E multiple keys", or "F error").
	ErrorReplies map[string]string
	// RejectSources maps a normalized source list (such as "BOGUS") to an error
	// message returned as "F <msg>\n" in response to !s<sources>.
	RejectSources map[string]string
	// DisableAQuery makes the mock server reject !a queries with
	// "F Unrecognised command: a\n", simulating pre-IRRd-4 servers.
	DisableAQuery bool
	// DisableEQuery makes the mock server reject !e exclusion commands with
	// "F Unrecognised command: e\n", simulating pre-IRRd-4.4 servers.
	DisableEQuery bool
}
