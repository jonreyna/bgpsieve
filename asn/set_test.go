// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package asn

import (
	"math"
	"slices"
	"testing"
)

func TestSetBasicOperations(t *testing.T) {

	t.Parallel()

	var zeroSet Set
	if !zeroSet.Empty() || zeroSet.Len() != 0 {
		t.Fatalf("zero-value Set should be empty, got len=%d", zeroSet.Len())
	}

	if !zeroSet.Add(42) {
		t.Fatal("zero-value Set.Add(42) = false, want true")
	}

	if !zeroSet.Contains(42) {
		t.Fatal("zero-value Set.Contains(42) = false, want true")
	}

	s := NewSet()
	if !s.Empty() || s.Len() != 0 || s.Slice() != nil {
		t.Fatal("new Set must be empty")
	}

	inputs := []ASN{
		math.MaxUint32,
		65536,
		65535,
		20597,
		1,
		0,
		262144,
		196611,
		65537,
		64,
		63,
	}

	for _, a := range inputs {
		if !s.Add(a) {
			t.Fatalf("Add(%d) first time = false, want true", a)
		}

		if s.Add(a) {
			t.Fatalf("Add(%d) duplicate = true, want false", a)
		}

		if !s.Contains(a) {
			t.Fatalf("Contains(%d) = false, want true", a)
		}
	}

	if s.Len() != len(inputs) {
		t.Fatalf("Len() = %d, want %d", s.Len(), len(inputs))
	}

	if s.Empty() {
		t.Fatal("Empty() = true on non-empty set")
	}

	if s.Contains(999999) {
		t.Fatal("Contains(999999) = true, want false (missing block)")
	}

	if s.Contains(2) {
		t.Fatal("Contains(2) = true, want false (existing block)")
	}

	want := slices.Clone(inputs)
	slices.Sort(want)
	if got := s.Slice(); !slices.Equal(got, want) {
		t.Fatalf("Slice() = %v, want %v", got, want)
	}

	// Early break during iteration.
	var first3 []ASN
	for a := range s.All() {
		first3 = append(first3, a)
		if len(first3) == 3 {
			break
		}
	}

	if !slices.Equal(first3, want[:3]) {
		t.Fatalf("early break yielded %v, want %v", first3, want[:3])
	}

	// Delete existing, already-deleted, and missing-block ASNs.
	if s.Delete(999999) {
		t.Fatal("Delete(999999) = true, want false (missing block)")
	}

	if s.Delete(2) {
		t.Fatal("Delete(2) = true, want false (unset bit)")
	}

	if !s.Delete(65536) {
		t.Fatal("Delete(65536) = false, want true")
	}

	if s.Delete(65536) {
		t.Fatal("second Delete(65536) = true, want false")
	}

	if s.Contains(65536) {
		t.Fatal("Contains(65536) = true after Delete")
	}

	if s.Len() != len(inputs)-1 {
		t.Fatalf("Len() after Delete = %d, want %d", s.Len(), len(inputs)-1)
	}
}

func TestSetNilSafety(t *testing.T) {

	t.Parallel()

	var s *Set
	if !s.Empty() {
		t.Fatal("nil.Empty() = false")
	}

	if s.Len() != 0 {
		t.Fatal("nil.Len() != 0")
	}

	if s.Contains(1) {
		t.Fatal("nil.Contains(1) = true")
	}

	if s.Delete(1) {
		t.Fatal("nil.Delete(1) = true")
	}

	if s.Clone() != nil {
		t.Fatal("nil.Clone() != nil")
	}

	if s.Slice() != nil {
		t.Fatal("nil.Slice() != nil")
	}

	for a := range s.All() {
		t.Fatalf("nil.All() yielded %d", a)
	}
}

func TestSetCloneIndependence(t *testing.T) {

	t.Parallel()

	orig := NewSet()
	orig.Add(100)
	orig.Add(200000)

	cp := orig.Clone()
	if !slices.Equal(cp.Slice(), []ASN{100, 200000}) {
		t.Fatalf("Clone() = %v, want [100 200000]", cp.Slice())
	}

	cp.Add(300000)
	cp.Delete(100)
	orig.Add(101)

	if !slices.Equal(orig.Slice(), []ASN{100, 101, 200000}) {
		t.Fatalf("orig mutated by clone: %v", orig.Slice())
	}

	if !slices.Equal(cp.Slice(), []ASN{200000, 300000}) {
		t.Fatalf("clone mutated by orig: %v", cp.Slice())
	}
}
