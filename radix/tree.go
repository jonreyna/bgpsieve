// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package radix

import (
	"encoding/binary"
	"iter"
	"math/bits"
	"net/netip"
)

type node struct {
	prefix       netip.Prefix
	parent       *node
	left         *node
	right        *node
	son          *node
	aggregateLow uint8
	aggregateHi  uint8
	isGlue       bool
	isAggregate  bool
}

func (n *node) entry() Entry {

	return Entry{
		Prefix:       n.prefix,
		IsAggregate:  n.isAggregate,
		AggregateLow: n.aggregateLow,
		AggregateHi:  n.aggregateHi,
	}
}

// Tree is a compressed binary Patricia radix tree storing IPv4 or IPv6
// prefixes for a single address family.
//
// Tree is not safe for concurrent mutation. To reuse a cached raw tree across
// concurrent requests applying different [Tree.Refine], [Tree.Aggregate], or
// [Tree.HyperAggregate] passes, call [Tree.Clone] first.
type Tree struct {
	ipv6      bool
	root      *node
	nodeCount int
}

// NewIPv4Tree returns an empty IPv4 [Tree].
func NewIPv4Tree() *Tree {
	return &Tree{ipv6: false}
}

// NewIPv6Tree returns an empty IPv6 [Tree].
func NewIPv6Tree() *Tree {
	return &Tree{ipv6: true}
}

// NewTree returns an empty [Tree] for IPv6 when ipv6 is true, or IPv4 when false.
func NewTree(ipv6 bool) *Tree {
	return &Tree{ipv6: ipv6}
}

// IsIPv6 reports whether t stores IPv6 prefixes (false means IPv4).
func (t *Tree) IsIPv6() bool {
	return t != nil && t.ipv6
}

// Empty reports whether t contains zero active (non-glue) entries.
func (t *Tree) Empty() bool {
	for range t.Entries() {
		return false
	}

	return true
}

// Len returns the number of active (non-glue) entries currently emitted by t,
// including secondary aggregated range entries.
func (t *Tree) Len() int {
	if t == nil || t.root == nil {
		return 0
	}

	return countActive(t.root)
}

func countActive(n *node) int {

	total := 0
	if !n.isGlue {
		total++
	}

	for s := n.son; s != nil; s = s.son {
		if !s.isGlue {
			total++
		}
	}

	if n.left != nil {
		total += countActive(n.left)
	}

	if n.right != nil {
		total += countActive(n.right)
	}

	return total
}

// Insert adds p (canonicalized via [netip.Prefix.Masked]) to t.
// It returns true if p was newly added (or promoted from a glue node), and
// false if p is invalid, has the wrong address family, or was already active.
func (t *Tree) Insert(p netip.Prefix) bool {

	if t == nil || !t.validFamily(p) {
		return false
	}

	p = p.Masked()

	if t.root == nil {
		t.root = &node{prefix: p}
		t.nodeCount = 1
		return true
	}

	slot := &t.root
	cur := t.root
	pBits := p.Bits()

	for {
		curBits := cur.prefix.Bits()
		eb := eqBits(p, cur.prefix)

		switch {
		case eb < pBits && eb < curBits:
			t.insertGlueSplit(slot, cur, p, eb)
			return true

		case eb == pBits && eb < curBits:
			t.insertSupernet(slot, cur, p, eb)
			return true

		case eb == curBits && eb < pBits:
			nextSlot := childSlot(cur, p, eb+1)
			if *nextSlot == nil {
				*nextSlot = &node{prefix: p, parent: cur}
				t.nodeCount++
				return true
			}

			slot = nextSlot
			cur = *nextSlot

		default: // curBits == pBits && eb == curBits
			if cur.isGlue {
				cur.isGlue = false
				return true
			}

			return false
		}
	}
}

func (t *Tree) insertGlueSplit(slot **node, cur *node, p netip.Prefix, eb int) {

	glue := &node{
		prefix: netip.PrefixFrom(p.Addr(), eb).Masked(),
		parent: cur.parent,
		isGlue: true,
	}

	leaf := &node{
		prefix: p,
		parent: glue,
	}

	if bitIsSet(p, eb+1) {
		glue.left = cur
		glue.right = leaf
	} else {
		glue.left = leaf
		glue.right = cur
	}

	cur.parent = glue
	*slot = glue
	t.nodeCount += 2
}

func (t *Tree) insertSupernet(slot **node, cur *node, p netip.Prefix, eb int) {

	n := &node{
		prefix: p,
		parent: cur.parent,
	}

	if bitIsSet(cur.prefix, eb+1) {
		n.right = cur
	} else {
		n.left = cur
	}

	cur.parent = n
	*slot = n
	t.nodeCount++
}

func childSlot(cur *node, p netip.Prefix, bit1Based int) **node {
	if bitIsSet(p, bit1Based) {
		return &cur.right
	}

	return &cur.left
}

// Lookup performs a longest-prefix match for p in t, returning the most
// specific active covering [Entry] and true, or the zero Entry and false if
// no active prefix in t covers p.
func (t *Tree) Lookup(p netip.Prefix) (Entry, bool) {

	if t == nil || t.root == nil || !t.validFamily(p) {
		return Entry{}, false
	}

	p = p.Masked()
	pBits := p.Bits()

	var candidate *node
	cur := t.root

	for cur != nil {
		curBits := cur.prefix.Bits()
		eb := eqBits(p, cur.prefix)

		switch {
		case curBits == pBits && eb == curBits:
			if !cur.isGlue {
				return cur.entry(), true
			}

			return candidateEntry(candidate)
		case eb < curBits:
			return candidateEntry(candidate)
		default: // eb == curBits && eb < pBits
			if !cur.isGlue {
				candidate = cur
			}

			cur = *childSlot(cur, p, eb+1)
		}
	}

	return candidateEntry(candidate)
}

// LookupExact searches t for an active entry whose prefix equals p exactly.
func (t *Tree) LookupExact(p netip.Prefix) (Entry, bool) {
	n := t.findExactNode(p)
	if n == nil || n.isGlue {
		return Entry{}, false
	}

	return n.entry(), true
}

// Delete removes the active prefix p from t and collapses any newly orphaned
// glue ancestors. It returns true if p was present and active.
func (t *Tree) Delete(p netip.Prefix) bool {

	n := t.findExactNode(p)
	if n == nil || n.isGlue {
		return false
	}

	t.unlinkNode(n)
	return true
}

func (t *Tree) findExactNode(p netip.Prefix) *node {

	if t == nil || t.root == nil || !t.validFamily(p) {
		return nil
	}

	p = p.Masked()
	pBits := p.Bits()
	cur := t.root

	for cur != nil {
		curBits := cur.prefix.Bits()
		eb := eqBits(p, cur.prefix)

		switch {
		case curBits == pBits && eb == curBits:
			return cur
		case eb < curBits:
			return nil
		default:
			cur = *childSlot(cur, p, eb+1)
		}
	}

	return nil
}

func (t *Tree) unlinkNode(n *node) {

	for n != nil {
		// Drop any secondary range nodes attached to the deleted node.
		for s := n.son; s != nil; s = s.son {
			t.nodeCount--
		}

		n.son = nil
		n.isAggregate = false
		n.aggregateLow = 0
		n.aggregateHi = 0

		if n.left != nil && n.right != nil {
			n.isGlue = true
			return
		}

		var child *node
		if n.right != nil {
			child = n.right
		} else if n.left != nil {
			child = n.left
		}

		parent := n.parent
		if child != nil {
			t.replaceInParent(n, child)
			child.parent = parent
			t.nodeCount--
			return
		}

		// Leaf node: disconnect from parent and collapse glue ancestors.
		t.replaceInParent(n, nil)
		t.nodeCount--
		if parent != nil && parent.isGlue {
			n = parent
			continue
		}

		return
	}
}

func (t *Tree) replaceInParent(oldNode, newNode *node) {

	if oldNode.parent == nil {
		t.root = newNode
		return
	}

	if oldNode.parent.left == oldNode {
		oldNode.parent.left = newNode
	} else {
		oldNode.parent.right = newNode
	}
}

// Clone returns an independent deep copy of t backed by a single contiguous
// node slab. This allows cached raw expansion trees to be shared safely across
// concurrent callers before applying [Tree.Refine], [Tree.RefineLow],
// [Tree.Aggregate], or [Tree.HyperAggregate].
//
// If t is nil, Clone returns nil.
func (t *Tree) Clone() *Tree {

	if t == nil {
		return nil
	}

	cp := &Tree{
		ipv6:      t.ipv6,
		nodeCount: t.nodeCount,
	}

	if t.root == nil {
		return cp
	}

	slab := make([]node, t.nodeCount)
	idx := 0
	cp.root = cloneNode(t.root, nil, slab, &idx)
	return cp
}

func cloneNode(src, parent *node, slab []node, idx *int) *node {

	dst := &slab[*idx]
	*idx++
	*dst = node{
		prefix:       src.prefix,
		parent:       parent,
		aggregateLow: src.aggregateLow,
		aggregateHi:  src.aggregateHi,
		isGlue:       src.isGlue,
		isAggregate:  src.isAggregate,
	}

	if src.son != nil {
		dst.son = cloneNode(src.son, nil, slab, idx)
	}

	if src.left != nil {
		dst.left = cloneNode(src.left, dst, slab, idx)
	}

	if src.right != nil {
		dst.right = cloneNode(src.right, dst, slab, idx)
	}

	return dst
}

// Entries returns an iterator over all active (non-glue) entries in t in
// deterministic pre-order (bit-0 child before bit-1 child), matching bgpq3's
// canonical output ordering. Any secondary aggregated ranges attached to a
// node are emitted immediately after the node itself.
func (t *Tree) Entries() iter.Seq[Entry] {

	return func(yield func(Entry) bool) {
		if t == nil || t.root == nil {
			return
		}

		walkEntries(t.root, yield)
	}
}

func walkEntries(n *node, yield func(Entry) bool) bool {

	if !n.isGlue {
		if !yield(n.entry()) {
			return false
		}
	}

	for s := n.son; s != nil; s = s.son {
		if !s.isGlue {
			if !yield(s.entry()) {
				return false
			}
		}
	}

	if n.left != nil && !walkEntries(n.left, yield) {
		return false
	}

	if n.right != nil && !walkEntries(n.right, yield) {
		return false
	}

	return true
}

func (t *Tree) validFamily(p netip.Prefix) bool {
	if !p.IsValid() || p.Addr().Zone() != "" {
		return false
	}

	return p.Addr().Is6() == t.ipv6
}

func candidateEntry(n *node) (Entry, bool) {
	if n == nil {
		return Entry{}, false
	}

	return n.entry(), true
}

func eqBits(a, b netip.Prefix) int {

	limit := min(a.Bits(), b.Bits())
	if a.Addr().Is4() {
		a4 := a.Addr().As4()
		b4 := b.Addr().As4()
		diff := binary.BigEndian.Uint32(a4[:]) ^ binary.BigEndian.Uint32(b4[:])
		return min(bits.LeadingZeros32(diff), limit)
	}

	a16 := a.Addr().As16()
	b16 := b.Addr().As16()
	hiDiff := binary.BigEndian.Uint64(a16[:8]) ^ binary.BigEndian.Uint64(b16[:8])
	if hiDiff != 0 {
		return min(bits.LeadingZeros64(hiDiff), limit)
	}

	loDiff := binary.BigEndian.Uint64(a16[8:]) ^ binary.BigEndian.Uint64(b16[8:])
	return min(64+bits.LeadingZeros64(loDiff), limit)
}

func bitIsSet(p netip.Prefix, bit1Based int) bool {

	if p.Addr().Is4() {
		if bit1Based < 1 || bit1Based > 32 {
			return false
		}

		a4 := p.Addr().As4()
		v := binary.BigEndian.Uint32(a4[:])
		return v&(uint32(1)<<(32-bit1Based)) != 0
	}

	if bit1Based < 1 || bit1Based > 128 {
		return false
	}

	a16 := p.Addr().As16()
	if bit1Based <= 64 {
		hi := binary.BigEndian.Uint64(a16[:8])
		return hi&(uint64(1)<<(64-bit1Based)) != 0
	}

	lo := binary.BigEndian.Uint64(a16[8:])
	return lo&(uint64(1)<<(128-bit1Based)) != 0
}
