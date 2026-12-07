package httpapi

// GenerateEntryDTO represents a single prefix rule inside JSON responses.
type GenerateEntryDTO struct {
	// Prefix is the canonical CIDR prefix string.
	Prefix string `json:"prefix"`
	// Exact is true when the rule matches Prefix exactly without a length range.
	Exact bool `json:"exact"`
	// GreaterEqual is the minimum matched mask length when Exact is false.
	GreaterEqual uint8 `json:"greater_equal,omitempty"`
	// LessEqual is the maximum matched mask length when Exact is false.
	LessEqual uint8 `json:"less_equal,omitempty"`
}
