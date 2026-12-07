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
func (capRule refineCap) hi(count *node) uint8 {

	if capRule.limit == nil {
		return capRule.maxLen
	}

	return min(capRule.maxLen, capRule.limit(count.prefix))
}

// lowHi returns where n's range ends in a refine-low pass: the end a refine
// pass gave it (or maxLen when it has none), capped at n's own limit.
func (capRule refineCap) lowHi(count *node) uint8 {

	high := capRule.maxLen
	if count.isAggregate {
		high = count.aggregateHi
	}

	if capRule.limit != nil {
		high = min(high, capRule.limit(count.prefix))
	}

	return high
}

// refineNode turns each entry shorter than its upper bound into the range
// from its own length to that bound, and marks the descendants the range
// covers as glue.
func (capRule refineCap) refineNode(count *node) {

	nBits := uint8(count.prefix.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	high := capRule.hi(count)
	switch {
	case !count.isGlue && nBits < high:
		count.isAggregate = true
		count.aggregateLow = nBits
		count.aggregateHi = high
		for _, c := range []*node{count.left, count.right} {
			if c != nil {
				capRule.glueCovered(c, high, high, capRule.hi)
				capRule.refineNode(c)
			}
		}

	case count.isGlue || nBits <= capRule.maxLen:
		for _, c := range []*node{count.left, count.right} {
			if c != nil {
				capRule.refineNode(c)
			}
		}
	}
}

// refineLowNode raises the start of each range at or below minLen to minLen,
// capped by lowHi. An entry left with no length from minLen to its cap
// matches nothing, so it becomes glue.
func (capRule refineCap) refineLowNode(count *node, minLen uint8) {

	nBits := uint8(count.prefix.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	switch {
	case !count.isGlue && nBits <= minLen:
		high := capRule.lowHi(count)
		if high < minLen {
			count.isGlue = true
			count.isAggregate = false
		} else {
			count.isAggregate = true
			count.aggregateLow = minLen
			count.aggregateHi = high
		}

		for _, c := range []*node{count.left, count.right} {
			if c != nil {
				capRule.glueCovered(c, minLen, high, capRule.lowHi)
				capRule.refineLowNode(c, minLen)
			}
		}

	case count.isGlue:
		for _, c := range []*node{count.left, count.right} {
			if c != nil {
				capRule.refineLowNode(c, minLen)
			}
		}
	}
}

// glueCovered marks n and its descendants no longer than maxBits as glue,
// since an ancestor's range ending at hi matches them. With per-entry limits,
// an entry whose own range (from ownHi) reaches past hi stays, so the
// more-specifics only it allows are kept.
func (capRule refineCap) glueCovered(count *node, maxBits, high uint8, ownHi func(*node) uint8) {

	if uint8(count.prefix.Bits()) <= maxBits { //nolint:gosec // Masked prefix Bits is 0..128.
		if capRule.limit == nil || count.isGlue || ownHi(count) <= high {
			count.isGlue = true
		}
	}

	if count.left != nil {
		capRule.glueCovered(count.left, maxBits, high, ownHi)
	}

	if count.right != nil {
		capRule.glueCovered(count.right, maxBits, high, ownHi)
	}
}
