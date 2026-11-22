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
func (e Entry) Matches(q netip.Prefix) bool {

	if !e.Prefix.IsValid() || !q.IsValid() {
		return false
	}

	q = q.Masked()
	if !e.IsAggregate {
		return q == e.Prefix
	}

	qBits := q.Bits()
	if qBits < e.Prefix.Bits() || qBits < int(e.AggregateLow) || qBits > int(e.AggregateHi) {
		return false
	}

	return e.Prefix.Contains(q.Addr())
}
