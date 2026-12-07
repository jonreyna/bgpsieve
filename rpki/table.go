package rpki

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

type trieNode struct {
	child [2]*trieNode
	vrps  []VRP
}

// Table is an immutable, concurrency-safe VRP lookup structure implementing
// RFC 6811 Route Origin Validation for IPv4 and IPv6.
type Table struct {
	v4    *trieNode
	v6    *trieNode
	all   []VRP
	byASN map[uint32][]VRP
	meta  Metadata
}

// NewTable constructs an immutable [Table] from vrps and optional meta.
// Malformed VRPs are skipped and added to meta.Malformed; duplicate VRPs are
// deduplicated and stored in deterministic canonical order.
func NewTable(vrps []VRP, meta *Metadata) *Table {

	var m Metadata
	if meta != nil {
		m = *meta
	}

	normalized := make([]VRP, 0, len(vrps))
	for _, raw := range vrps {
		v, ok := raw.Normalize()
		if !ok {
			m.Malformed++
			continue
		}

		normalized = append(normalized, v)
	}

	slices.SortFunc(normalized, compareVRP)
	normalized = slices.Compact(normalized)

	t := &Table{
		all:   normalized,
		byASN: make(map[uint32][]VRP),
		meta:  m,
	}

	for _, v := range normalized {
		t.insert(v)
		if v.ASN != 0 {
			t.byASN[v.ASN] = append(t.byASN[v.ASN], v)
		}
	}

	return t
}

func (t *Table) insert(v VRP) {

	var root **trieNode
	if v.Prefix.Addr().Is6() {
		root = &t.v6
	} else {
		root = &t.v4
	}

	if *root == nil {
		*root = &trieNode{}
	}

	cur := *root
	addrBytes := v.Prefix.Addr().AsSlice()
	bits := v.Prefix.Bits()
	for i := range bits {
		bit := (addrBytes[i/8] >> (7 - uint(i%8))) & 1
		if cur.child[bit] == nil {
			cur.child[bit] = &trieNode{}
		}

		cur = cur.child[bit]
	}

	cur.vrps = append(cur.vrps, v)
}

// Validate evaluates the (prefix, origin) pair under RFC 6811.
// AS0 VRPs (ASN == 0) cover prefixes and never validate any route.
// A nil Table returns [NotFound].
func (t *Table) Validate(prefix netip.Prefix, origin uint32) State {

	if t == nil || !prefix.IsValid() {
		return NotFound
	}

	prefix = prefix.Masked()
	cur := t.v4
	if prefix.Addr().Is6() {
		cur = t.v6
	}

	if cur == nil {
		return NotFound
	}

	addrBytes := prefix.Addr().AsSlice()
	bits := prefix.Bits()
	pLen := uint8(bits) //nolint:gosec // Masked prefix Bits is 0..128.
	covered := false

	for depth := 0; cur != nil; depth++ {
		for _, v := range cur.vrps {
			covered = true
			if origin != 0 && v.ASN == origin && pLen <= v.MaxLength {
				return Valid
			}
		}

		if depth == bits {
			break
		}

		bit := (addrBytes[depth/8] >> (7 - uint(depth%8))) & 1
		cur = cur.child[bit]
	}

	if covered {
		return Invalid
	}

	return NotFound
}

// ValidateDetail evaluates (prefix, origin) under RFC 6811 and returns all
// covering VRPs along with a matching VRP when the result is [Valid].
func (t *Table) ValidateDetail(prefix netip.Prefix, origin uint32) ValidationResult {

	if t == nil || !prefix.IsValid() {
		return ValidationResult{State: NotFound}
	}

	prefix = prefix.Masked()
	cur := t.v4
	if prefix.Addr().Is6() {
		cur = t.v6
	}

	if cur == nil {
		return ValidationResult{State: NotFound}
	}

	addrBytes := prefix.Addr().AsSlice()
	bits := prefix.Bits()
	pLen := uint8(bits) //nolint:gosec // Masked prefix Bits is 0..128.

	var (
		covering []VRP
		matched  *VRP
	)

	for depth := 0; cur != nil; depth++ {
		for _, v := range cur.vrps {
			covering = append(covering, v)
			if matched == nil && origin != 0 && v.ASN == origin && pLen <= v.MaxLength {
				vCopy := v
				matched = &vCopy
			}
		}

		if depth == bits {
			break
		}

		bit := (addrBytes[depth/8] >> (7 - uint(depth%8))) & 1
		cur = cur.child[bit]
	}

	if len(covering) == 0 {
		return ValidationResult{State: NotFound}
	}

	slices.SortFunc(covering, compareVRP)
	if matched != nil {
		return ValidationResult{
			State:    Valid,
			Covering: covering,
			Matched:  matched,
		}
	}

	return ValidationResult{
		State:    Invalid,
		Covering: covering,
	}
}

// maxClockSkew is how far in the future a dataset's timestamp may lie before
// [Table.CheckFreshness] stops trusting it.
const maxClockSkew = 5 * time.Minute

// CheckFreshness verifies that the dataset's effective timestamp (see
// [Metadata.EffectiveTimestamp]) is within maxAge of now. It returns
// [ErrStaleData] when the dataset is older, when its timestamp is more than
// five minutes in the future, or when it has no timestamp, since its age is
// then unknown. A non-positive maxAge disables the check.
func (t *Table) CheckFreshness(now time.Time, maxAge time.Duration) error {

	if t == nil || maxAge <= 0 {
		return nil
	}

	ts := t.meta.EffectiveTimestamp()
	age := now.Sub(ts)
	switch {
	case ts.IsZero():
		return fmt.Errorf("%w: VRP dataset has no export or modification time, so its age is unknown", ErrStaleData)

	case age < -maxClockSkew:
		return fmt.Errorf("%w: VRP dataset time %s is %s in the future", ErrStaleData, ts.Format(time.RFC3339), (-age).Round(time.Second))

	case age > maxAge:
		return fmt.Errorf("%w: VRP dataset age %s exceeds max-age %s", ErrStaleData, age.Round(time.Second), maxAge)
	}

	return nil
}

// Len returns the number of unique valid VRPs stored in t.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}

	return len(t.all)
}

// Metadata returns a copy of t's provenance and loader diagnostics.
func (t *Table) Metadata() Metadata {
	if t == nil {
		return Metadata{}
	}

	return t.meta
}

// All returns a cloned slice of all unique VRPs in canonical order.
func (t *Table) All() []VRP {
	if t == nil {
		return nil
	}

	return slices.Clone(t.all)
}

// VRPsForASN returns a cloned slice of all non-AS0 VRPs authorizing asn.
func (t *Table) VRPsForASN(asn uint32) []VRP {
	if t == nil || asn == 0 {
		return nil
	}

	return slices.Clone(t.byASN[asn])
}

// MaxSafeLength returns the longest prefix length to which prefix can be
// refined without admitting a more-specific route, announced by one of
// origins, that RFC 6811 validation finds Invalid.
//
// When VRPs cover prefix, the result is the largest maxLength among the
// covering VRPs that validate prefix for one of origins, or prefix's own
// length when none does. When no VRP covers prefix, the result is one less
// than the length of the shortest VRP inside prefix, whatever its ASN, or the
// address family's maximum length when no VRP lies inside prefix. A nil Table
// returns the address family's maximum length.
func (t *Table) MaxSafeLength(prefix netip.Prefix, origins []uint32) uint8 {

	if !prefix.IsValid() {
		return 0
	}

	prefix = prefix.Masked()
	familyMax := uint8(32)
	var cur *trieNode
	if prefix.Addr().Is6() {
		familyMax = 128
		if t != nil {
			cur = t.v6
		}
	} else if t != nil {
		cur = t.v4
	}

	addrBytes := prefix.Addr().AsSlice()
	bits := prefix.Bits()
	pLen := uint8(bits) //nolint:gosec // Masked prefix Bits is 0..128.
	covered := false
	longest := pLen

	for depth := 0; cur != nil; depth++ {
		for _, v := range cur.vrps {
			covered = true
			if v.ASN != 0 && v.MaxLength > longest && slices.Contains(origins, v.ASN) {
				longest = v.MaxLength
			}
		}

		if depth == bits {
			break
		}

		bit := (addrBytes[depth/8] >> (7 - uint(depth%8))) & 1
		cur = cur.child[bit]
	}

	switch {
	case covered:
		return longest

	case cur == nil:
		return familyMax

	default:
		return shortestVRPDepth(cur, pLen, familyMax) - 1
	}
}

// shortestVRPDepth returns the depth of the shallowest VRP below n, which sits
// at depth, or familyMax+1 when there is none.
func shortestVRPDepth(n *trieNode, depth, familyMax uint8) uint8 {

	level := []*trieNode{n}
	for d := depth + 1; d <= familyMax && len(level) > 0; d++ {
		var next []*trieNode
		for _, x := range level {
			for _, c := range x.child {
				if c == nil {
					continue
				}

				if len(c.vrps) > 0 {
					return d
				}

				next = append(next, c)
			}
		}

		level = next
	}

	return familyMax + 1
}
