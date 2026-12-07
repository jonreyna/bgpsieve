package expand

import (
	"cmp"
	"iter"
	"net/netip"
	"slices"

	"github.com/jonreyna/bgpsieve/asn"
)

// OriginIndex maps canonical IPv4 and IPv6 prefixes to their originating ASNs
// and provenance sources collected during expansion.
//
// OriginIndex is not safe for concurrent mutation. Call [OriginIndex.Clone]
// before mutating an index shared from a cached [RawResult].
type OriginIndex struct {
	entries map[netip.Prefix]OriginInfo
}

// NewOriginIndex returns an empty [OriginIndex].
func NewOriginIndex() *OriginIndex {
	return &OriginIndex{
		entries: make(map[netip.Prefix]OriginInfo),
	}
}

// AddOrigin records origin as an originating ASN for p with optional source tag.
func (idx *OriginIndex) AddOrigin(prefix netip.Prefix, origin asn.ASN, source string) {

	if idx == nil || !prefix.IsValid() || origin == 0 {
		return
	}

	if idx.entries == nil {
		idx.entries = make(map[netip.Prefix]OriginInfo)
	}

	prefix = prefix.Masked()
	info := idx.entries[prefix]
	info.ASNs = insertSortedASN(info.ASNs, origin)
	if source != "" {
		info.Sources = insertSortedString(info.Sources, source)
	}

	idx.entries[prefix] = info
}

// MarkUnknown records that p was seen without a known origin ASN (such as a
// static prefix, route-set member, or IRRd !a reply).
func (idx *OriginIndex) MarkUnknown(prefix netip.Prefix, source string) {

	if idx == nil || !prefix.IsValid() {
		return
	}

	if idx.entries == nil {
		idx.entries = make(map[netip.Prefix]OriginInfo)
	}

	prefix = prefix.Masked()
	info := idx.entries[prefix]
	info.Unknown = true
	if source != "" {
		info.Sources = insertSortedString(info.Sources, source)
	}

	idx.entries[prefix] = info
}

// SetResolvedOrigins records resolved origin ASNs for a previously
// origin-unknown prefix (for example, via IRRd !r<prefix>,o) and clears its
// Unknown flag when at least one valid origin is provided.
func (idx *OriginIndex) SetResolvedOrigins(prefix netip.Prefix, origins []asn.ASN, source string) {

	if idx == nil || !prefix.IsValid() || len(origins) == 0 {
		return
	}

	if idx.entries == nil {
		idx.entries = make(map[netip.Prefix]OriginInfo)
	}

	prefix = prefix.Masked()
	info := idx.entries[prefix]
	added := false
	for _, o := range origins {
		if o == 0 {
			continue
		}

		info.ASNs = insertSortedASN(info.ASNs, o)
		added = true
	}

	if !added {
		return
	}

	info.Unknown = false
	if source != "" {
		info.Sources = insertSortedString(info.Sources, source)
	}

	idx.entries[prefix] = info
}

// Lookup returns a cloned [OriginInfo] for p and reports whether p is present.
func (idx *OriginIndex) Lookup(prefix netip.Prefix) (OriginInfo, bool) {

	if idx == nil || len(idx.entries) == 0 || !prefix.IsValid() {
		return OriginInfo{}, false
	}

	info, ok := idx.entries[prefix.Masked()]
	if !ok {
		return OriginInfo{}, false
	}

	return info.Clone(), true
}

// Delete removes p from the index.
func (idx *OriginIndex) Delete(prefix netip.Prefix) {

	if idx == nil || len(idx.entries) == 0 || !prefix.IsValid() {
		return
	}

	delete(idx.entries, prefix.Masked())
}

// Len returns the number of prefixes indexed.
func (idx *OriginIndex) Len() int {

	if idx == nil {
		return 0
	}

	return len(idx.entries)
}

// Clone returns a deep copy of idx, or nil when idx is nil.
func (idx *OriginIndex) Clone() *OriginIndex {

	if idx == nil {
		return nil
	}

	out := &OriginIndex{
		entries: make(map[netip.Prefix]OriginInfo, len(idx.entries)),
	}

	for p, info := range idx.entries {
		out.entries[p] = info.Clone()
	}

	return out
}

// All iterates over all indexed prefixes in deterministic canonical order
// (IPv4 before IPv6, ascending address then prefix length).
func (idx *OriginIndex) All() iter.Seq2[netip.Prefix, OriginInfo] {

	return func(yield func(netip.Prefix, OriginInfo) bool) {

		if idx == nil || len(idx.entries) == 0 {
			return
		}

		keys := make([]netip.Prefix, 0, len(idx.entries))
		for p := range idx.entries {
			keys = append(keys, p)
		}

		slices.SortFunc(keys, comparePrefix)
		for _, p := range keys {
			if !yield(p, idx.entries[p].Clone()) {
				return
			}
		}
	}
}

func comparePrefix(first, second netip.Prefix) int {

	if first.Addr().Is6() != second.Addr().Is6() {
		if !first.Addr().Is6() {
			return -1
		}

		return 1
	}

	if c := first.Addr().Compare(second.Addr()); c != 0 {
		return c
	}

	return cmp.Compare(first.Bits(), second.Bits())
}

func insertSortedASN(slice []asn.ASN, val asn.ASN) []asn.ASN {

	pos, found := slices.BinarySearch(slice, val)
	if found {
		return slice
	}

	return slices.Insert(slice, pos, val)
}

func insertSortedString(slice []string, val string) []string {

	pos, found := slices.BinarySearch(slice, val)
	if found {
		return slice
	}

	return slices.Insert(slice, pos, val)
}
