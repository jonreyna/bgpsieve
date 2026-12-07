package rpki

type trieNode struct {
	child [2]*trieNode
	vrps  []VRP
}
