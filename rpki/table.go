package rpki

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jonreyna/bgpsieve/asn"
)

// Table is an immutable, concurrency-safe VRP lookup structure implementing
// RFC 6811 Route Origin Validation for IPv4 and IPv6.
type Table struct {
	v4    *trieNode
	v6    *trieNode
	all   []VRP
	byASN map[asn.ASN][]int
	meta  Metadata
}

// maxClockSkew is how far in the future a dataset's timestamp may lie before
// [Table.CheckFreshness] stops trusting it.
const maxClockSkew = 5 * time.Minute

const (
	bitsPerByte      = 8
	byteHighBitIndex = 7
	ipv4MaxBits      = 32
	ipv6MaxBits      = 128
)

// NewTable constructs an immutable [Table] from vrps and optional meta.
// Malformed VRPs are skipped and added to meta.Malformed; duplicate VRPs are
// deduplicated and stored in deterministic canonical order.
func NewTable(vrps []VRP, meta *Metadata) *Table {

	var match Metadata
	if meta != nil {
		match = *meta
	}

	normalized := make([]VRP, 0, len(vrps))
	for _, raw := range vrps {
		value, ok := raw.Normalize()
		if !ok {
			match.Malformed++
			continue
		}

		normalized = append(normalized, value)
	}

	return indexRecords(normalized, &match)
}

// indexRecords takes ownership of already normalized records.
func indexRecords(normalized []VRP, meta *Metadata) *Table {
	slices.SortFunc(normalized, compareVRP)
	normalized = slices.Compact(normalized)

	table := &Table{
		all:   normalized,
		byASN: make(map[asn.ASN][]int),
		meta:  *meta,
	}

	for index, v := range normalized {
		table.insert(index)
		if v.ASN != 0 {
			table.byASN[v.ASN] = append(table.byASN[v.ASN], index)
		}
	}

	return table
}

// Validate evaluates the (prefix, origin) pair under RFC 6811.
// AS0 VRPs (ASN == 0) cover prefixes and never validate any route.
// A nil Table returns [NotFound].
func (table *Table) Validate(prefix netip.Prefix, origin asn.ASN) State {

	if table == nil || !prefix.IsValid() {
		return NotFound
	}

	prefix = prefix.Masked()
	cur := table.v4
	if prefix.Addr().Is6() {
		cur = table.v6
	}

	if cur == nil {
		return NotFound
	}

	addrBytes := prefix.Addr().AsSlice()
	bits := prefix.Bits()
	pLen := uint8(bits) //nolint:gosec // Masked prefix Bits is 0..128.
	covered := false

	for depth := 0; cur != nil; depth++ {
		for _, v := range table.all[cur.first:cur.end] {
			covered = true
			if origin != 0 && v.ASN == origin && pLen <= v.MaxLength {
				return Valid
			}
		}

		if depth == bits {
			break
		}

		bit := (addrBytes[depth/bitsPerByte] >> (byteHighBitIndex - uint(depth%bitsPerByte))) & 1
		cur = cur.child[bit]
	}

	if covered {
		return Invalid
	}

	return NotFound
}

// ValidateDetail evaluates (prefix, origin) under RFC 6811 and returns all
// covering VRPs along with a matching VRP when the result is [Valid].
func (table *Table) ValidateDetail(prefix netip.Prefix, origin asn.ASN) ValidationResult {

	if table == nil || !prefix.IsValid() {
		return ValidationResult{State: NotFound}
	}

	prefix = prefix.Masked()
	cur := table.v4
	if prefix.Addr().Is6() {
		cur = table.v6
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
		for _, v := range table.all[cur.first:cur.end] {
			covering = append(covering, v)
			if matched == nil && origin != 0 && v.ASN == origin && pLen <= v.MaxLength {
				vCopy := v
				matched = &vCopy
			}
		}

		if depth == bits {
			break
		}

		bit := (addrBytes[depth/bitsPerByte] >> (byteHighBitIndex - uint(depth%bitsPerByte))) & 1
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

// CheckFreshness verifies that the dataset's effective timestamp (see
// [Metadata.EffectiveTimestamp]) is within maxAge of now. It returns
// [ErrStaleData] when the dataset is older, when its timestamp is more than
// five minutes in the future, or when it has no timestamp, since its age is
// then unknown. A non-positive maxAge disables the check.
func (table *Table) CheckFreshness(now time.Time, maxAge time.Duration) error {

	if table == nil || maxAge <= 0 {
		return nil
	}

	timestamp := table.meta.EffectiveTimestamp()
	age := now.Sub(timestamp)
	switch {
	case timestamp.IsZero():
		return fmt.Errorf("%w: VRP dataset has no export or modification time, so its age is unknown", ErrStaleData)

	case age < -maxClockSkew:
		return fmt.Errorf(
			"%w: VRP dataset time %s is %s in the future",
			ErrStaleData, timestamp.Format(time.RFC3339), (-age).Round(time.Second),
		)

	case age > maxAge:
		return fmt.Errorf("%w: VRP dataset age %s exceeds max-age %s", ErrStaleData, age.Round(time.Second), maxAge)
	}

	return nil
}

// Len returns the number of unique valid VRPs stored in t.
func (table *Table) Len() int {

	if table == nil {
		return 0
	}

	return len(table.all)
}

// Metadata returns a copy of t's provenance and loader diagnostics.
func (table *Table) Metadata() Metadata {

	if table == nil {
		return Metadata{}
	}

	return table.meta
}

// All returns a cloned slice of all unique VRPs in canonical order.
func (table *Table) All() []VRP {

	if table == nil {
		return nil
	}

	return slices.Clone(table.all)
}

// VRPsForASN returns a cloned slice of all non-AS0 VRPs authorizing asn.
func (table *Table) VRPsForASN(origin asn.ASN) []VRP {

	if table == nil || origin == 0 {
		return nil
	}

	var result []VRP
	for _, index := range table.byASN[origin] {
		result = append(result, table.all[index])
	}
	return result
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
// returns the address family's maximum length. Covering-only sources always
// return the input length because they cannot exclude invalid descendants.
func (table *Table) MaxSafeLength(prefix netip.Prefix, origins []asn.ASN) uint8 {

	if !prefix.IsValid() {
		return 0
	}

	prefix = prefix.Masked()
	familyMax := uint8(ipv4MaxBits)
	var cur *trieNode
	if prefix.Addr().Is6() {
		familyMax = ipv6MaxBits
		if table != nil {
			cur = table.v6
		}
	} else if table != nil {
		cur = table.v4
	}

	addrBytes := prefix.Addr().AsSlice()
	bits := prefix.Bits()
	pLen := uint8(bits) //nolint:gosec // Masked prefix Bits is 0..128.
	if table != nil && table.meta.CoveringOnly {
		return pLen
	}

	covered := false
	longest := pLen

	for depth := 0; cur != nil; depth++ {
		for _, v := range table.all[cur.first:cur.end] {
			covered = true
			if v.ASN != 0 && v.MaxLength > longest && slices.Contains(origins, v.ASN) {
				longest = v.MaxLength
			}
		}

		if depth == bits {
			break
		}

		bit := (addrBytes[depth/bitsPerByte] >> (byteHighBitIndex - uint(depth%bitsPerByte))) & 1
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

// Digest returns the SHA-256 identity of the canonical effective records.
// Changing timestamps or record order alone does not change this identity.
func (table *Table) Digest() string {

	hash := sha256.New()
	for _, record := range table.all {
		//nolint:errcheck // The digest writer cannot fail.
		_, _ = fmt.Fprintf(hash, "%s %d %d %q\n", record.Prefix, record.MaxLength, record.ASN, record.TA)
	}

	return hex.EncodeToString(hash.Sum(nil))
}

func (table *Table) insert(index int) {
	value := table.all[index]

	var root **trieNode
	if value.Prefix.Addr().Is6() {
		root = &table.v6
	} else {
		root = &table.v4
	}

	if *root == nil {
		*root = &trieNode{}
	}

	cur := *root
	addrBytes := value.Prefix.Addr().AsSlice()
	bits := value.Prefix.Bits()
	for i := range bits {
		bit := (addrBytes[i/bitsPerByte] >> (byteHighBitIndex - uint(i%bitsPerByte))) & 1
		if cur.child[bit] == nil {
			cur.child[bit] = &trieNode{}
		}

		cur = cur.child[bit]
	}

	if cur.end == 0 {
		cur.first = index
	}
	cur.end = index + 1
}

// shortestVRPDepth returns the depth of the shallowest VRP below n, which sits
// at depth, or familyMax+1 when there is none.
func shortestVRPDepth(n *trieNode, depth, familyMax uint8) uint8 {

	level := []*trieNode{n}
	for data := depth + 1; data <= familyMax && len(level) > 0; data++ {
		var next []*trieNode
		for _, x := range level {
			for _, char := range x.child {
				if char == nil {
					continue
				}

				if char.end > 0 {
					return data
				}

				next = append(next, char)
			}
		}

		level = next
	}

	return familyMax + 1
}
