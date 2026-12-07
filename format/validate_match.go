package format

import (
	"fmt"
	"strings"
)

// maxMatchLen is the longest Match, in bytes, that renderers accept.
const maxMatchLen = 1024

// ValidateMatch returns [ErrInvalidMatch] unless match is safe to write into
// Juniper config as extra route-filter conditions: at most 1024 bytes, with no
// control characters other than tab. Newlines, carriage returns, braces,
// semicolons, and comment starts (#, /*, */) can close the condition, add
// statements, or hide the config after it, so they are allowed only when
// allowDelimiters is set (see [Options.AllowMatchDelimiters]).
func ValidateMatch(match string, allowDelimiters bool) error {

	if len(match) > maxMatchLen {
		return fmt.Errorf("%w: exceeds maximum length of %d bytes", ErrInvalidMatch, maxMatchLen)
	}

	for i := range len(match) {
		if b := match[i]; (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b == 0x7f {
			return fmt.Errorf("%w: contains disallowed control characters", ErrInvalidMatch)
		}
	}

	if !allowDelimiters &&
		(strings.ContainsAny(match, "\n\r{};#") || strings.Contains(match, "/*") || strings.Contains(match, "*/")) {
		return fmt.Errorf("%w: contains a newline, brace, semicolon, or comment", ErrInvalidMatch)
	}

	return nil
}
