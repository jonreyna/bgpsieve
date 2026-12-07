package irrd

import "fmt"

// ErrorProtocol represents a structured error status ('E' or 'F') returned by
// an IRRd server in response to a command.
type ErrorProtocol struct {
	// Code is the single-byte IRRd reply code ('E' for multiple-key error, 'F'
	// for general failure).
	Code byte
	// Command is the IRRd command that triggered the error, when known.
	Command string
	// Message is the human-readable error text returned by IRRd after Code.
	Message string
}

// Error implements the error interface.
func (protocolErr *ErrorProtocol) Error() string {

	if protocolErr.Command != "" {
		return fmt.Sprintf("irrd %c error for %q: %s", protocolErr.Code, protocolErr.Command, protocolErr.Message)
	}

	return fmt.Sprintf("irrd %c error: %s", protocolErr.Code, protocolErr.Message)
}
