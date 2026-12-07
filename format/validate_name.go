package format

import "fmt"

// maxNameLen is the longest Name, in bytes, that renderers accept.
const maxNameLen = 256

// ValidateName returns [ErrInvalidName] unless name is safe to write into
// router config as a list, set, or policy name: at most 256 bytes of ASCII
// letters, digits, and the punctuation . _ : / -. Anything else, such as
// whitespace, quotes, or braces, could end the name and add config of its
// own. An empty name is valid and means [DefaultName].
func ValidateName(name string) error {

	if len(name) > maxNameLen {
		return fmt.Errorf("%w: exceeds maximum length of %d bytes", ErrInvalidName, maxNameLen)
	}

	for i := range len(name) {
		b := name[i]
		isAlpha := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
		isDigit := b >= '0' && b <= '9'
		isAllowedPunct := b == '.' || b == '_' || b == ':' || b == '/' || b == '-'
		if !isAlpha && !isDigit && !isAllowedPunct {
			return fmt.Errorf("%w: contains disallowed whitespace, control, or delimiter characters", ErrInvalidName)
		}
	}

	return nil
}
