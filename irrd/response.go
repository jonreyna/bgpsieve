package irrd

// Response represents the parsed IRRd reply to a single wire command.
type Response struct {
	// Code is the IRRd leading reply code: 'A' (data returned), 'C' (no data),
	// 'D' (key not found), 'E' (multiple keys), or 'F' (error).
	Code byte
	// Tokens contains the whitespace-separated tokens returned in an 'A' payload.
	Tokens []string
	// PayloadBytes is the raw byte length declared by an 'A<len>' reply.
	PayloadBytes int
	// Message contains the trailing status text for 'E' or 'F' replies.
	Message string
}

// Err returns a typed error for non-'A' responses ([ErrNoData] for 'C',
// [ErrKeyNotFound] for 'D', or *[ProtocolError] for 'E'/'F'), and nil for 'A'.
func (r Response) Err(cmd string) error {

	switch r.Code {
	case 'A':
		return nil

	case 'C':
		return ErrNoData

	case 'D':
		return ErrKeyNotFound

	case 'E', 'F':
		return &ProtocolError{
			Code:    r.Code,
			Command: cmd,
			Message: r.Message,
		}

	default:
		return ErrMalformedReply
	}
}
