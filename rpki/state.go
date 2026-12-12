package rpki

// State represents an RFC 6811 Route Origin Validation outcome for a
// (prefix, origin ASN) pair.
type State uint8

const (
	// NotEvaluated is the zero value before validation.
	NotEvaluated State = iota
	// NotFound indicates that no covering VRP exists for the prefix.
	NotFound
	// Valid indicates that at least one covering VRP matches the origin ASN
	// and permits the prefix length (prefixLen <= maxLength).
	Valid
	// Invalid indicates that at least one covering VRP exists for the prefix
	// (including AS0 VRPs), and none makes the (prefix, origin) pair valid.
	Invalid
)

// String returns the canonical RFC 6811 state name ("NotFound", "Valid", or "Invalid").
func (state State) String() string {

	switch state {
	case NotEvaluated:
		return "NotEvaluated"
	case NotFound:
		return "NotFound"

	case Valid:
		return "Valid"

	case Invalid:
		return "Invalid"

	default:
		return "Unknown"
	}
}
