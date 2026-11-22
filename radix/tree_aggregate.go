// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package radix

// Aggregate compacts t bottom-up into mathematically equivalent prefix-length
// ranges (matching bgpq3's -A algorithm).
//
// No prefix absent from t will be allowed by the resulting entries, and no
// prefix present in t will be denied. When an exact prefix coexists with
// sibling aggregated ranges under it, secondary range entries are attached to
// the node's son chain.
func (t *Tree) Aggregate() {
	if t == nil || t.root == nil {
		return
	}

	t.aggregateNode(t.root)
}

func (t *Tree) aggregateNode(n *node) {

	if n.left != nil {
		t.aggregateNode(n.left)
	}

	if n.right != nil {
		t.aggregateNode(n.right)
	}

	if n.left == nil || n.right == nil {
		return
	}

	nBits := uint8(n.prefix.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	childBits := int(nBits) + 1
	l := n.left
	r := n.right
	if l.prefix.Bits() != childBits || r.prefix.Bits() != childBits {
		return
	}

	switch {
	case !r.isAggregate && !l.isAggregate && !r.isGlue && !l.isGlue:
		t.mergeExactChildren(n, l, r, nBits)

	case !r.isGlue && !l.isGlue && r.isAggregate && l.isAggregate &&
		r.aggregateHi == l.aggregateHi && r.aggregateLow == l.aggregateLow:
		t.mergeAggregateChildren(n, l, r, nBits)

	case l.son != nil && !l.son.isGlue && !r.isGlue &&
		r.isAggregate && l.son.isAggregate &&
		r.aggregateHi == l.son.aggregateHi && r.aggregateLow == l.son.aggregateLow:
		t.mergeNodeAndSon(n, r, l.son)

	case r.son != nil && !r.son.isGlue && !l.isGlue &&
		l.isAggregate && r.son.isAggregate &&
		l.aggregateHi == r.son.aggregateHi && l.aggregateLow == r.son.aggregateLow:
		t.mergeNodeAndSon(n, l, r.son)
	}
}

func (t *Tree) mergeExactChildren(n, l, r *node, nBits uint8) {

	n.isAggregate = true
	r.isGlue = true
	l.isGlue = true
	n.aggregateHi = nBits + 1
	if n.isGlue {
		n.isGlue = false
		n.aggregateLow = nBits + 1
	} else {
		n.aggregateLow = nBits
	}

	if r.son != nil && l.son != nil &&
		!r.son.isGlue && !l.son.isGlue &&
		r.son.isAggregate && l.son.isAggregate &&
		r.son.aggregateHi == l.son.aggregateHi &&
		r.son.aggregateLow == l.son.aggregateLow {
		n.son = t.newAggregateSon(n, r.son.aggregateLow, r.son.aggregateHi)
		r.son.isGlue = true
		l.son.isGlue = true
	}
}

func (t *Tree) mergeAggregateChildren(n, l, r *node, nBits uint8) {

	switch {
	case n.isGlue:
		r.isGlue = true
		l.isGlue = true
		n.isAggregate = true
		n.isGlue = false
		n.aggregateHi = r.aggregateHi
		n.aggregateLow = r.aggregateLow

	case r.aggregateLow == nBits+1:
		r.isGlue = true
		l.isGlue = true
		n.isAggregate = true
		n.aggregateHi = r.aggregateHi
		n.aggregateLow = nBits

	default:
		n.son = t.newAggregateSon(n, r.aggregateLow, r.aggregateHi)
		r.isGlue = true
		l.isGlue = true

		if r.son != nil && l.son != nil &&
			!r.son.isGlue && !l.son.isGlue &&
			r.son.isAggregate && l.son.isAggregate &&
			r.son.aggregateHi == l.son.aggregateHi &&
			r.son.aggregateLow == l.son.aggregateLow {
			n.son.son = t.newAggregateSon(n, r.son.aggregateLow, r.son.aggregateHi)
			r.son.isGlue = true
			l.son.isGlue = true
		}
	}
}

func (t *Tree) mergeNodeAndSon(n, aggChild, sonChild *node) {

	if n.isGlue {
		aggChild.isGlue = true
		sonChild.isGlue = true
		n.isAggregate = true
		n.isGlue = false
		n.aggregateHi = aggChild.aggregateHi
		n.aggregateLow = aggChild.aggregateLow
		return
	}

	n.son = t.newAggregateSon(n, aggChild.aggregateLow, aggChild.aggregateHi)
	aggChild.isGlue = true
	sonChild.isGlue = true
}

func (t *Tree) newAggregateSon(parent *node, low, hi uint8) *node {

	t.nodeCount++
	return &node{
		prefix:       parent.prefix,
		isAggregate:  true,
		aggregateLow: low,
		aggregateHi:  hi,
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
func (t *Tree) HyperAggregate() {
	if t == nil || t.root == nil {
		return
	}

	hyperAggregateNode(t.root)
}

func hyperAggregateNode(n *node) {

	if !n.isGlue {
		n.isAggregate = false
		n.aggregateLow = 0
		n.aggregateHi = 0
		markSonChainGlue(n.son)
		if n.left != nil {
			markSubtreeGlue(n.left)
		}

		if n.right != nil {
			markSubtreeGlue(n.right)
		}

		return
	}

	if n.left != nil {
		hyperAggregateNode(n.left)
	}

	if n.right != nil {
		hyperAggregateNode(n.right)
	}
}

func markSubtreeGlue(n *node) {

	n.isGlue = true
	markSonChainGlue(n.son)
	if n.left != nil {
		markSubtreeGlue(n.left)
	}

	if n.right != nil {
		markSubtreeGlue(n.right)
	}
}

func markSonChainGlue(s *node) {
	for ; s != nil; s = s.son {
		s.isGlue = true
	}
}
