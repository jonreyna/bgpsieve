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

	set := NewSet()
	if !set.Empty() || set.Len() != 0 || set.Slice() != nil {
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

	for _, first := range inputs {
		if !set.Add(first) {
			t.Fatalf("Add(%d) first time = false, want true", first)
		}

		if set.Add(first) {
			t.Fatalf("Add(%d) duplicate = true, want false", first)
		}

		if !set.Contains(first) {
			t.Fatalf("Contains(%d) = false, want true", first)
		}
	}

	if set.Len() != len(inputs) {
		t.Fatalf("Len() = %d, want %d", set.Len(), len(inputs))
	}

	if set.Empty() {
		t.Fatal("Empty() = true on non-empty set")
	}

	if set.Contains(999999) {
		t.Fatal("Contains(999999) = true, want false (missing block)")
	}

	if set.Contains(2) {
		t.Fatal("Contains(2) = true, want false (existing block)")
	}

	want := slices.Clone(inputs)
	slices.Sort(want)
	if got := set.Slice(); !slices.Equal(got, want) {
		t.Fatalf("Slice() = %v, want %v", got, want)
	}

	// Early break during iteration.
	var first3 []ASN
	for a := range set.All() {
		first3 = append(first3, a)
		if len(first3) == 3 {
			break
		}
	}

	if !slices.Equal(first3, want[:3]) {
		t.Fatalf("early break yielded %v, want %v", first3, want[:3])
	}

	// Delete existing, already-deleted, and missing-block ASNs.
	if set.Delete(999999) {
		t.Fatal("Delete(999999) = true, want false (missing block)")
	}

	if set.Delete(2) {
		t.Fatal("Delete(2) = true, want false (unset bit)")
	}

	if !set.Delete(65536) {
		t.Fatal("Delete(65536) = false, want true")
	}

	if set.Delete(65536) {
		t.Fatal("second Delete(65536) = true, want false")
	}

	if set.Contains(65536) {
		t.Fatal("Contains(65536) = true after Delete")
	}

	if set.Len() != len(inputs)-1 {
		t.Fatalf("Len() after Delete = %d, want %d", set.Len(), len(inputs)-1)
	}
}

func TestSetNilSafety(t *testing.T) {

	t.Parallel()

	var set *Set
	if !set.Empty() {
		t.Fatal("nil.Empty() = false")
	}

	if set.Len() != 0 {
		t.Fatal("nil.Len() != 0")
	}

	if set.Contains(1) {
		t.Fatal("nil.Contains(1) = true")
	}

	if set.Delete(1) {
		t.Fatal("nil.Delete(1) = true")
	}

	if set.Clone() != nil {
		t.Fatal("nil.Clone() != nil")
	}

	if set.Slice() != nil {
		t.Fatal("nil.Slice() != nil")
	}

	for a := range set.All() {
		t.Fatalf("nil.All() yielded %d", a)
	}
}

func TestSetCloneIndependence(t *testing.T) {

	t.Parallel()

	orig := NewSet()
	orig.Add(100)
	orig.Add(200000)

	cloned := orig.Clone()
	if !slices.Equal(cloned.Slice(), []ASN{100, 200000}) {
		t.Fatalf("Clone() = %v, want [100 200000]", cloned.Slice())
	}

	cloned.Add(300000)
	cloned.Delete(100)
	orig.Add(101)

	if !slices.Equal(orig.Slice(), []ASN{100, 101, 200000}) {
		t.Fatalf("orig mutated by clone: %v", orig.Slice())
	}

	if !slices.Equal(cloned.Slice(), []ASN{200000, 300000}) {
		t.Fatalf("clone mutated by orig: %v", cloned.Slice())
	}
}
