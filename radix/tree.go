package radix

import (
	"encoding/binary"
	"iter"
	"math/bits"
	"net/netip"
)

const (
	ipv4Bits   = 32
	uint64Bits = 64
	ipv6Bits   = 128
)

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

// IPv4Tree returns an empty IPv4 [Tree].
func IPv4Tree() *Tree {
	return &Tree{ipv6: false}
}

// IPv6Tree returns an empty IPv6 [Tree].
func IPv6Tree() *Tree {
	return &Tree{ipv6: true}
}

// NewTree returns an empty [Tree] for IPv6 when ipv6 is true, or IPv4 when false.
func NewTree(ipv6 bool) *Tree {
	return &Tree{ipv6: ipv6}
}

// IsIPv6 reports whether t stores IPv6 prefixes (false means IPv4).
func (tree *Tree) IsIPv6() bool {
	return tree != nil && tree.ipv6
}

// Empty reports whether t contains zero active (non-glue) entries.
func (tree *Tree) Empty() bool {

	for range tree.Entries() {
		return false
	}

	return true
}

// Len returns the number of active (non-glue) entries currently emitted by t,
// including secondary aggregated range entries.
func (tree *Tree) Len() int {

	if tree == nil || tree.root == nil {
		return 0
	}

	return countActive(tree.root)
}

// Insert adds p (canonicalized via [netip.Prefix.Masked]) to t.
// It returns true if p was newly added (or promoted from a glue node), and
// false if p is invalid, has the wrong address family, or was already active.
func (tree *Tree) Insert(prefix netip.Prefix) bool {

	if tree == nil || !tree.validFamily(prefix) {
		return false
	}

	prefix = prefix.Masked()

	if tree.root == nil {
		tree.root = &node{prefix: prefix}
		tree.nodeCount = 1
		return true
	}

	slot := &tree.root
	cur := tree.root
	pBits := prefix.Bits()

	for {
		curBits := cur.prefix.Bits()
		entryBytes := eqBits(prefix, cur.prefix)

		switch {
		case entryBytes < pBits && entryBytes < curBits:
			tree.insertGlueSplit(slot, cur, prefix, entryBytes)
			return true

		case entryBytes == pBits && entryBytes < curBits:
			tree.insertSupernet(slot, cur, prefix, entryBytes)
			return true

		case entryBytes == curBits && entryBytes < pBits:
			nextSlot := childSlot(cur, prefix, entryBytes+1)
			if *nextSlot == nil {
				*nextSlot = &node{prefix: prefix, parent: cur}
				tree.nodeCount++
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

// Lookup performs a longest-prefix match for p in t, returning the most
// specific active covering [Entry] and true, or the zero Entry and false if
// no active prefix in t covers p.
func (tree *Tree) Lookup(prefix netip.Prefix) (Entry, bool) {

	if tree == nil || tree.root == nil || !tree.validFamily(prefix) {
		return Entry{}, false
	}

	prefix = prefix.Masked()
	pBits := prefix.Bits()

	var candidate *node
	cur := tree.root

	for cur != nil {
		curBits := cur.prefix.Bits()
		entryBytes := eqBits(prefix, cur.prefix)

		switch {
		case curBits == pBits && entryBytes == curBits:
			if !cur.isGlue {
				return cur.entry(), true
			}

			return candidateEntry(candidate)

		case entryBytes < curBits:
			return candidateEntry(candidate)

		default: // eb == curBits && eb < pBits
			if !cur.isGlue {
				candidate = cur
			}

			cur = *childSlot(cur, prefix, entryBytes+1)
		}
	}

	return candidateEntry(candidate)
}

// LookupExact searches t for an active entry whose prefix equals p exactly.
func (tree *Tree) LookupExact(p netip.Prefix) (Entry, bool) {

	n := tree.findExactNode(p)
	if n == nil || n.isGlue {
		return Entry{}, false
	}

	return n.entry(), true
}

// Delete removes the active prefix p from t and collapses any newly orphaned
// glue ancestors. It returns true if p was present and active.
func (tree *Tree) Delete(p netip.Prefix) bool {

	n := tree.findExactNode(p)
	if n == nil || n.isGlue {
		return false
	}

	tree.unlinkNode(n)
	return true
}

// Clone returns an independent deep copy of t backed by a single contiguous
// node slab. This allows cached raw expansion trees to be shared safely across
// concurrent callers before applying [Tree.Refine], [Tree.RefineLow],
// [Tree.Aggregate], or [Tree.HyperAggregate].
//
// If t is nil, Clone returns nil.
func (tree *Tree) Clone() *Tree {

	if tree == nil {
		return nil
	}

	cloned := &Tree{
		ipv6:      tree.ipv6,
		nodeCount: tree.nodeCount,
	}

	if tree.root == nil {
		return cloned
	}

	slab := make([]node, tree.nodeCount)
	idx := 0
	cloned.root = cloneNode(tree.root, nil, slab, &idx)
	return cloned
}

// Entries returns an iterator over all active (non-glue) entries in t in
// deterministic pre-order (bit-0 child before bit-1 child), matching bgpq3's
// canonical output ordering. Any secondary aggregated ranges attached to a
// node are emitted immediately after the node itself.
func (tree *Tree) Entries() iter.Seq[Entry] {

	return func(yield func(Entry) bool) {

		if tree == nil || tree.root == nil {
			return
		}

		walkEntries(tree.root, yield)
	}
}

func (tree *Tree) insertGlueSplit(slot **node, cur *node, prefix netip.Prefix, entryBytes int) {

	glue := &node{
		prefix: netip.PrefixFrom(prefix.Addr(), entryBytes).Masked(),
		parent: cur.parent,
		isGlue: true,
	}

	leaf := &node{
		prefix: prefix,
		parent: glue,
	}

	if bitIsSet(prefix, entryBytes+1) {
		glue.left = cur
		glue.right = leaf
	} else {
		glue.left = leaf
		glue.right = cur
	}

	cur.parent = glue
	*slot = glue
	tree.nodeCount += 2
}

func (tree *Tree) insertSupernet(slot **node, cur *node, p netip.Prefix, entryBytes int) {

	count := &node{
		prefix: p,
		parent: cur.parent,
	}

	if bitIsSet(cur.prefix, entryBytes+1) {
		count.right = cur
	} else {
		count.left = cur
	}

	cur.parent = count
	*slot = count
	tree.nodeCount++
}

func (tree *Tree) findExactNode(prefix netip.Prefix) *node {

	if tree == nil || tree.root == nil || !tree.validFamily(prefix) {
		return nil
	}

	prefix = prefix.Masked()
	pBits := prefix.Bits()
	cur := tree.root

	for cur != nil {
		curBits := cur.prefix.Bits()
		entryBytes := eqBits(prefix, cur.prefix)

		switch {
		case curBits == pBits && entryBytes == curBits:
			return cur

		case entryBytes < curBits:
			return nil

		default:
			cur = *childSlot(cur, prefix, entryBytes+1)
		}
	}

	return nil
}

func (tree *Tree) unlinkNode(count *node) {

	for count != nil {
		// Drop any secondary range nodes attached to the deleted node.
		for s := count.son; s != nil; s = s.son {
			tree.nodeCount--
		}

		count.son = nil
		count.isAggregate = false
		count.aggregateLow = 0
		count.aggregateHi = 0

		if count.left != nil && count.right != nil {
			count.isGlue = true
			return
		}

		var child *node
		if count.right != nil {
			child = count.right
		} else if count.left != nil {
			child = count.left
		}

		parent := count.parent
		if child != nil {
			tree.replaceInParent(count, child)
			child.parent = parent
			tree.nodeCount--
			return
		}

		// Leaf node: disconnect from parent and collapse glue ancestors.
		tree.replaceInParent(count, nil)
		tree.nodeCount--
		if parent != nil && parent.isGlue {
			count = parent
			continue
		}

		return
	}
}

func (tree *Tree) replaceInParent(oldNode, newNode *node) {

	if oldNode.parent == nil {
		tree.root = newNode
		return
	}

	if oldNode.parent.left == oldNode {
		oldNode.parent.left = newNode
	} else {
		oldNode.parent.right = newNode
	}
}

func (tree *Tree) validFamily(prefix netip.Prefix) bool {

	if !prefix.IsValid() || prefix.Addr().Zone() != "" {
		return false
	}

	return prefix.Addr().Is6() == tree.ipv6
}

func countActive(count *node) int {

	total := 0
	if !count.isGlue {
		total++
	}

	for s := count.son; s != nil; s = s.son {
		if !s.isGlue {
			total++
		}
	}

	if count.left != nil {
		total += countActive(count.left)
	}

	if count.right != nil {
		total += countActive(count.right)
	}

	return total
}

func childSlot(cur *node, p netip.Prefix, bit1Based int) **node {

	if bitIsSet(p, bit1Based) {
		return &cur.right
	}

	return &cur.left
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

func walkEntries(count *node, yield func(Entry) bool) bool {

	if !count.isGlue {
		if !yield(count.entry()) {
			return false
		}
	}

	for s := count.son; s != nil; s = s.son {
		if !s.isGlue {
			if !yield(s.entry()) {
				return false
			}
		}
	}

	if count.left != nil && !walkEntries(count.left, yield) {
		return false
	}

	if count.right != nil && !walkEntries(count.right, yield) {
		return false
	}

	return true
}

func candidateEntry(count *node) (Entry, bool) {

	if count == nil {
		return Entry{}, false
	}

	return count.entry(), true
}

func eqBits(first, second netip.Prefix) int {

	limit := min(first.Bits(), second.Bits())
	if first.Addr().Is4() {
		a4 := first.Addr().As4()
		b4 := second.Addr().As4()
		diff := binary.BigEndian.Uint32(a4[:]) ^ binary.BigEndian.Uint32(b4[:])
		return min(bits.LeadingZeros32(diff), limit)
	}

	a16 := first.Addr().As16()
	b16 := second.Addr().As16()
	hiDiff := binary.BigEndian.Uint64(a16[:8]) ^ binary.BigEndian.Uint64(b16[:8])
	if hiDiff != 0 {
		return min(bits.LeadingZeros64(hiDiff), limit)
	}

	loDiff := binary.BigEndian.Uint64(a16[8:]) ^ binary.BigEndian.Uint64(b16[8:])
	return min(uint64Bits+bits.LeadingZeros64(loDiff), limit)
}

func bitIsSet(prefix netip.Prefix, bit1Based int) bool {

	if prefix.Addr().Is4() {
		if bit1Based < 1 || bit1Based > ipv4Bits {
			return false
		}

		a4 := prefix.Addr().As4()
		v := binary.BigEndian.Uint32(a4[:])
		return v&(uint32(1)<<(ipv4Bits-bit1Based)) != 0
	}

	if bit1Based < 1 || bit1Based > ipv6Bits {
		return false
	}

	a16 := prefix.Addr().As16()
	if bit1Based <= uint64Bits {
		hi := binary.BigEndian.Uint64(a16[:8])
		return hi&(uint64(1)<<(uint64Bits-bit1Based)) != 0
	}

	lo := binary.BigEndian.Uint64(a16[8:])
	return lo&(uint64(1)<<(ipv6Bits-bit1Based)) != 0
}
