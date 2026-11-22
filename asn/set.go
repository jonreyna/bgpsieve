// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package asn

import (
	"iter"
	"math/bits"
	"slices"
)

const (
	wordsPerBlock = 1024
	wordShift     = 6
	wordMask      = 63
	low16Mask     = 0xFFFF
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
		blocks: make(map[uint16]*[wordsPerBlock]uint64, 4),
	}
}

// Add inserts a into s. It returns true if a was not previously present.
func (s *Set) Add(a ASN) bool {

	hi := uint16(a >> 16)
	lo := uint16(a & low16Mask)

	if s.blocks == nil {
		s.blocks = make(map[uint16]*[wordsPerBlock]uint64, 4)
	}

	blk, ok := s.blocks[hi]
	if !ok {
		blk = new([wordsPerBlock]uint64)
		s.blocks[hi] = blk
	}

	wordIdx := lo >> wordShift
	mask := uint64(1) << (lo & wordMask)
	if blk[wordIdx]&mask != 0 {
		return false
	}

	blk[wordIdx] |= mask
	s.count++
	return true
}

// Delete removes a from s. It returns true if a was previously present.
func (s *Set) Delete(a ASN) bool {

	if s == nil || s.count == 0 {
		return false
	}

	hi := uint16(a >> 16)
	blk, ok := s.blocks[hi]
	if !ok {
		return false
	}

	lo := uint16(a & low16Mask)
	wordIdx := lo >> wordShift
	mask := uint64(1) << (lo & wordMask)
	if blk[wordIdx]&mask == 0 {
		return false
	}

	blk[wordIdx] &^= mask
	s.count--
	return true
}

// Contains reports whether a is present in s.
func (s *Set) Contains(a ASN) bool {

	if s == nil || s.count == 0 {
		return false
	}

	hi := uint16(a >> 16)
	blk, ok := s.blocks[hi]
	if !ok {
		return false
	}

	lo := uint16(a & low16Mask)
	return blk[lo>>wordShift]&(uint64(1)<<(lo&wordMask)) != 0
}

// Len returns the number of ASNs currently stored in s.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}

	return s.count
}

// Empty reports whether s contains no ASNs.
func (s *Set) Empty() bool {
	return s == nil || s.count == 0
}

// Clone returns an independent deep copy of s.
// If s is nil, Clone returns nil.
func (s *Set) Clone() *Set {

	if s == nil {
		return nil
	}

	cp := &Set{
		blocks: make(map[uint16]*[wordsPerBlock]uint64, len(s.blocks)),
		count:  s.count,
	}

	for hi, blk := range s.blocks {
		blkCopy := *blk
		cp.blocks[hi] = &blkCopy
	}

	return cp
}

// All returns an iterator yielding every ASN in s in strictly ascending
// numeric order.
func (s *Set) All() iter.Seq[ASN] {

	return func(yield func(ASN) bool) {
		if s == nil || s.count == 0 {
			return
		}

		keys := make([]uint16, 0, len(s.blocks))
		for hi := range s.blocks {
			keys = append(keys, hi)
		}

		slices.Sort(keys)

		for _, hi := range keys {
			blk := s.blocks[hi]
			base := uint32(hi) << 16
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
func (s *Set) Slice() []ASN {

	if s == nil || s.count == 0 {
		return nil
	}

	out := make([]ASN, 0, s.count)
	for a := range s.All() {
		out = append(out, a)
	}

	return out
}
