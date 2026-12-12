package asn

import (
	"iter"
	"math/bits"
	"slices"
)

const (
	wordsPerBlock      = 1024
	wordShift          = 6
	wordMask           = 63
	low16Mask          = 0xFFFF
	high16Shift        = 16
	initialBlockMapCap = 4
)

// Set is a memory-compact, ordered set of 32-bit [ASN] values.
//
// Memory is allocated lazily in 8 KiB blocks (one block per 65,536-ASN range),
// mirroring bgpq3's sparse bitmap while using 64-bit word scanning and
// [bits.TrailingZeros64] for fast sorted iteration.
//
// Set is not safe for concurrent mutation. Call [Set.Clone] to create an
// independent copy before sharing across goroutines.
type Set struct {
	blocks map[uint16]*[wordsPerBlock]uint64
	count  int
}

// NewSet returns an initialized, empty [Set].
func NewSet() *Set {
	return &Set{
		blocks: make(map[uint16]*[wordsPerBlock]uint64, initialBlockMapCap),
	}
}

// Add inserts a into s. It returns true if a was not previously present.
func (set *Set) Add(a ASN) bool {

	high := uint16(a >> high16Shift)
	low := uint16(a & low16Mask)

	if set.blocks == nil {
		set.blocks = make(map[uint16]*[wordsPerBlock]uint64, initialBlockMapCap)
	}

	blk, ok := set.blocks[high]
	if !ok {
		blk = new([wordsPerBlock]uint64)
		set.blocks[high] = blk
	}

	wordIdx := low >> wordShift
	mask := uint64(1) << (low & wordMask)
	if blk[wordIdx]&mask != 0 {
		return false
	}

	blk[wordIdx] |= mask
	set.count++
	return true
}

// Delete removes a from s. It returns true if a was previously present.
func (set *Set) Delete(value ASN) bool {

	if set == nil || set.count == 0 {
		return false
	}

	hi := uint16(value >> high16Shift)
	blk, ok := set.blocks[hi]
	if !ok {
		return false
	}

	lo := uint16(value & low16Mask)
	wordIdx := lo >> wordShift
	mask := uint64(1) << (lo & wordMask)
	if blk[wordIdx]&mask == 0 {
		return false
	}

	blk[wordIdx] &^= mask
	set.count--
	return true
}

// Contains reports whether a is present in s.
func (set *Set) Contains(value ASN) bool {

	if set == nil || set.count == 0 {
		return false
	}

	hi := uint16(value >> high16Shift)
	blk, ok := set.blocks[hi]
	if !ok {
		return false
	}

	lo := uint16(value & low16Mask)
	return blk[lo>>wordShift]&(uint64(1)<<(lo&wordMask)) != 0
}

// Len returns the number of ASNs currently stored in s.
func (set *Set) Len() int {

	if set == nil {
		return 0
	}

	return set.count
}

// Empty reports whether s contains no ASNs.
func (set *Set) Empty() bool {
	return set == nil || set.count == 0
}

// Clone returns an independent deep copy of s.
// If s is nil, Clone returns nil.
func (set *Set) Clone() *Set {

	if set == nil {
		return nil
	}

	cloned := &Set{
		blocks: make(map[uint16]*[wordsPerBlock]uint64, len(set.blocks)),
		count:  set.count,
	}

	for hi, blk := range set.blocks {
		blkCopy := *blk
		cloned.blocks[hi] = &blkCopy
	}

	return cloned
}

// All returns an iterator yielding every ASN in s in strictly ascending
// numeric order.
func (set *Set) All() iter.Seq[ASN] {

	return func(yield func(ASN) bool) {

		if set == nil || set.count == 0 {
			return
		}

		keys := make([]uint16, 0, len(set.blocks))
		for hi := range set.blocks {
			keys = append(keys, hi)
		}

		slices.Sort(keys)

		for _, hi := range keys {
			blk := set.blocks[hi]
			base := uint32(hi) << high16Shift
			for wordIdx, word := range blk {
				for word != 0 {
					bit := uint32(bits.TrailingZeros64(word)) //nolint:gosec // TrailingZeros64 returns 0..64; non-zero word is 0..63.
					val := ASN(base | (uint32(wordIdx) << wordShift) | bit)
					if !yield(val) {
						return
					}

					word &= word - 1
				}
			}
		}
	}
}

// Slice returns all ASNs in s in strictly ascending numeric order.
func (set *Set) Slice() []ASN {

	if set == nil || set.count == 0 {
		return nil
	}

	out := make([]ASN, 0, set.count)
	for a := range set.All() {
		out = append(out, a)
	}

	return out
}

// AllocatedBytes reports bitmap storage, including sparsely populated pages.
func (set *Set) AllocatedBytes() int64 {

	if set == nil {
		return 0
	}

	const bytesPerWord = 8
	return int64(len(set.blocks)) * wordsPerBlock * bytesPerWord
}
