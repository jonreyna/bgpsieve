package radix

import "net/netip"

// refineCap carries one refinement pass's length bounds down the tree, for
// [Tree.RefineCapped] and [Tree.RefineLowCapped].
type refineCap struct {
	// maxLen is the pass's upper bound: -R's length for a refine pass, or the
	// address family's maximum length for a refine-low pass.
	maxLen uint8
	// limit returns an entry's own upper bound. Nil means no entry has one.
	limit func(netip.Prefix) uint8
}

// hi returns where n's refined range ends in a refine pass: the smaller of
// maxLen and n's own limit.
func (r refineCap) hi(n *node) uint8 {

	if r.limit == nil {
		return r.maxLen
	}

	return min(r.maxLen, r.limit(n.prefix))
}

// lowHi returns where n's range ends in a refine-low pass: the end a refine
// pass gave it (or maxLen when it has none), capped at n's own limit.
func (r refineCap) lowHi(n *node) uint8 {

	hi := r.maxLen
	if n.isAggregate {
		hi = n.aggregateHi
	}

	if r.limit != nil {
		hi = min(hi, r.limit(n.prefix))
	}

	return hi
}

// refineNode turns each entry shorter than its upper bound into the range
// from its own length to that bound, and marks the descendants the range
// covers as glue.
func (r refineCap) refineNode(n *node) {

	nBits := uint8(n.prefix.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	hi := r.hi(n)
	switch {
	case !n.isGlue && nBits < hi:
		n.isAggregate = true
		n.aggregateLow = nBits
		n.aggregateHi = hi
		for _, c := range []*node{n.left, n.right} {
			if c != nil {
				r.glueCovered(c, hi, hi, r.hi)
				r.refineNode(c)
			}
		}

	case n.isGlue || nBits <= r.maxLen:
		for _, c := range []*node{n.left, n.right} {
			if c != nil {
				r.refineNode(c)
			}
		}
	}
}

// refineLowNode raises the start of each range at or below minLen to minLen,
// capped by lowHi. An entry left with no length from minLen to its cap
// matches nothing, so it becomes glue.
func (r refineCap) refineLowNode(n *node, minLen uint8) {

	nBits := uint8(n.prefix.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	switch {
	case !n.isGlue && nBits <= minLen:
		hi := r.lowHi(n)
		if hi < minLen {
			n.isGlue = true
			n.isAggregate = false
		} else {
			n.isAggregate = true
			n.aggregateLow = minLen
			n.aggregateHi = hi
		}

		for _, c := range []*node{n.left, n.right} {
			if c != nil {
				r.glueCovered(c, minLen, hi, r.lowHi)
				r.refineLowNode(c, minLen)
			}
		}

	case n.isGlue:
		for _, c := range []*node{n.left, n.right} {
			if c != nil {
				r.refineLowNode(c, minLen)
			}
		}
	}
}

// glueCovered marks n and its descendants no longer than maxBits as glue,
// since an ancestor's range ending at hi matches them. With per-entry limits,
// an entry whose own range (from ownHi) reaches past hi stays, so the
// more-specifics only it allows are kept.
func (r refineCap) glueCovered(n *node, maxBits, hi uint8, ownHi func(*node) uint8) {

	if uint8(n.prefix.Bits()) <= maxBits { //nolint:gosec // Masked prefix Bits is 0..128.
		if r.limit == nil || n.isGlue || ownHi(n) <= hi {
			n.isGlue = true
		}
	}

	if n.left != nil {
		r.glueCovered(n.left, maxBits, hi, ownHi)
	}

	if n.right != nil {
		r.glueCovered(n.right, maxBits, hi, ownHi)
	}
}
