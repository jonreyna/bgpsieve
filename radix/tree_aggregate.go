package radix

// Aggregate compacts t bottom-up into mathematically equivalent prefix-length
// ranges (matching bgpq3's -A algorithm).
//
// No prefix absent from t will be allowed by the resulting entries, and no
// prefix present in t will be denied. When an exact prefix coexists with
// sibling aggregated ranges under it, secondary range entries are attached to
// the node's son chain.
func (tree *Tree) Aggregate() {

	if tree == nil || tree.root == nil {
		return
	}

	tree.aggregateNode(tree.root)
}

func (tree *Tree) aggregateNode(parent *node) {

	if parent.left != nil {
		tree.aggregateNode(parent.left)
	}

	if parent.right != nil {
		tree.aggregateNode(parent.right)
	}

	if parent.left == nil || parent.right == nil {
		return
	}

	nBits := uint8(parent.prefix.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	childBits := int(nBits) + 1
	left := parent.left
	right := parent.right
	if left.prefix.Bits() != childBits || right.prefix.Bits() != childBits {
		return
	}

	switch {
	case !right.isAggregate && !left.isAggregate && !right.isGlue && !left.isGlue:
		tree.mergeExactChildren(parent, left, right, nBits)

	case !right.isGlue && !left.isGlue && right.isAggregate && left.isAggregate &&
		right.aggregateHi == left.aggregateHi && right.aggregateLow == left.aggregateLow:
		tree.mergeAggregateChildren(parent, left, right, nBits)

	case left.son != nil && !left.son.isGlue && !right.isGlue &&
		right.isAggregate && left.son.isAggregate &&
		right.aggregateHi == left.son.aggregateHi && right.aggregateLow == left.son.aggregateLow:
		tree.mergeNodeAndSon(parent, right, left.son)

	case right.son != nil && !right.son.isGlue && !left.isGlue &&
		left.isAggregate && right.son.isAggregate &&
		left.aggregateHi == right.son.aggregateHi && left.aggregateLow == right.son.aggregateLow:
		tree.mergeNodeAndSon(parent, left, right.son)
	}
}

func (tree *Tree) mergeExactChildren(parent, left, right *node, nBits uint8) {

	parent.isAggregate = true
	right.isGlue = true
	left.isGlue = true
	parent.aggregateHi = nBits + 1
	if parent.isGlue {
		parent.isGlue = false
		parent.aggregateLow = nBits + 1
	} else {
		parent.aggregateLow = nBits
	}

	if right.son != nil && left.son != nil &&
		!right.son.isGlue && !left.son.isGlue &&
		right.son.isAggregate && left.son.isAggregate &&
		right.son.aggregateHi == left.son.aggregateHi &&
		right.son.aggregateLow == left.son.aggregateLow {
		parent.son = tree.newAggregateSon(parent, right.son.aggregateLow, right.son.aggregateHi)
		right.son.isGlue = true
		left.son.isGlue = true
	}
}

func (tree *Tree) mergeAggregateChildren(parent, left, right *node, nBits uint8) {

	switch {
	case parent.isGlue:
		right.isGlue = true
		left.isGlue = true
		parent.isAggregate = true
		parent.isGlue = false
		parent.aggregateHi = right.aggregateHi
		parent.aggregateLow = right.aggregateLow

	case right.aggregateLow == nBits+1:
		right.isGlue = true
		left.isGlue = true
		parent.isAggregate = true
		parent.aggregateHi = right.aggregateHi
		parent.aggregateLow = nBits

	default:
		parent.son = tree.newAggregateSon(parent, right.aggregateLow, right.aggregateHi)
		right.isGlue = true
		left.isGlue = true

		if right.son != nil && left.son != nil &&
			!right.son.isGlue && !left.son.isGlue &&
			right.son.isAggregate && left.son.isAggregate &&
			right.son.aggregateHi == left.son.aggregateHi &&
			right.son.aggregateLow == left.son.aggregateLow {
			parent.son.son = tree.newAggregateSon(parent, right.son.aggregateLow, right.son.aggregateHi)
			right.son.isGlue = true
			left.son.isGlue = true
		}
	}
}

func (tree *Tree) mergeNodeAndSon(parent, aggChild, sonChild *node) {

	if parent.isGlue {
		aggChild.isGlue = true
		sonChild.isGlue = true
		parent.isAggregate = true
		parent.isGlue = false
		parent.aggregateHi = aggChild.aggregateHi
		parent.aggregateLow = aggChild.aggregateLow
		return
	}

	parent.son = tree.newAggregateSon(parent, aggChild.aggregateLow, aggChild.aggregateHi)
	aggChild.isGlue = true
	sonChild.isGlue = true
}

func (tree *Tree) newAggregateSon(parent *node, low, high uint8) *node {

	tree.nodeCount++
	return &node{
		prefix:       parent.prefix,
		isAggregate:  true,
		aggregateLow: low,
		aggregateHi:  high,
	}
}

// HyperAggregate collapses t into minimal covering supernets only (matching
// bgpq3's -H second pass). Every top-most active node has its aggregate range
// and secondary son ranges cleared, and all covered descendants are marked as
// glue.
//
// Callers replicating bgpq3 -H should call [Tree.Aggregate] before calling
// [Tree.HyperAggregate] so adjacent sibling prefixes merge into supernets
// prior to pruning specifics.
func (tree *Tree) HyperAggregate() {

	if tree == nil || tree.root == nil {
		return
	}

	hyperAggregateNode(tree.root)
}

func hyperAggregateNode(count *node) {

	if !count.isGlue {
		count.isAggregate = false
		count.aggregateLow = 0
		count.aggregateHi = 0
		markSonChainGlue(count.son)
		if count.left != nil {
			markSubtreeGlue(count.left)
		}

		if count.right != nil {
			markSubtreeGlue(count.right)
		}

		return
	}

	if count.left != nil {
		hyperAggregateNode(count.left)
	}

	if count.right != nil {
		hyperAggregateNode(count.right)
	}
}

func markSubtreeGlue(count *node) {

	count.isGlue = true
	markSonChainGlue(count.son)
	if count.left != nil {
		markSubtreeGlue(count.left)
	}

	if count.right != nil {
		markSubtreeGlue(count.right)
	}
}

func markSonChainGlue(s *node) {
	for ; s != nil; s = s.son {
		s.isGlue = true
	}
}
