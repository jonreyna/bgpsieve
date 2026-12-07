package radix

import "net/netip"

// Entry represents a single active prefix rule emitted by a [Tree].
//
// When IsAggregate is false, the entry matches Prefix exactly.
// When IsAggregate is true, the entry matches prefixes covered by Prefix
// whose mask length is within [AggregateLow, AggregateHi] inclusive.
type Entry struct {
	// Prefix is the canonical masked IPv4 or IPv6 network prefix for this rule.
	Prefix netip.Prefix
	// IsAggregate reports whether this entry matches a prefix-length range
	// [AggregateLow, AggregateHi] rather than matching Prefix exactly.
	IsAggregate bool
	// AggregateLow is the minimum matched mask length when IsAggregate is true.
	AggregateLow uint8
	// AggregateHi is the maximum matched mask length when IsAggregate is true.
	AggregateHi uint8
}

// Matches reports whether candidate prefix q is matched by e.
// Both IPv4 and IPv6 prefixes are canonicalized via [netip.Prefix.Masked]
// before comparison.
func (entry Entry) Matches(query netip.Prefix) bool {

	if !entry.Prefix.IsValid() || !query.IsValid() {
		return false
	}

	query = query.Masked()
	if !entry.IsAggregate {
		return query == entry.Prefix
	}

	qBits := query.Bits()
	if qBits < entry.Prefix.Bits() || qBits < int(entry.AggregateLow) || qBits > int(entry.AggregateHi) {
		return false
	}

	return entry.Prefix.Contains(query.Addr())
}
