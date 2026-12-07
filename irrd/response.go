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
// [ErrKeyNotFound] for 'D', or *[ErrorProtocol] for 'E'/'F'), and nil for 'A'.
func (response Response) Err(cmd string) error {

	switch response.Code {
	case 'A':
		return nil

	case 'C':
		return ErrNoData

	case 'D':
		return ErrKeyNotFound

	case 'E', 'F':
		return &ErrorProtocol{
			Code:    response.Code,
			Command: cmd,
			Message: response.Message,
		}

	default:
		return ErrMalformedReply
	}
}
