package rpki

type trieNode struct {
	child [2]*trieNode
	// Identical prefixes are adjacent in the canonical record slice.
	first, end int
}
