package format

// Compat selects a coherent set of rendering conventions.
type Compat string

const (
	// CompatBgpq3 matches bgpq3 while retaining documented output corrections.
	CompatBgpq3 Compat = "bgpq3"
	// CompatBgpq4 matches bgpq4 formatting.
	CompatBgpq4 Compat = "bgpq4"
	// CompatLegacy preserves escaped slashes and unclosed Nokia transactions for historical fixtures.
	CompatLegacy Compat = "legacy"
)
