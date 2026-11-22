// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package radix

import "net/netip"

// Entry represents a single active prefix rule emitted by a [Tree].
//
// When IsAggregate is false, the entry matches Prefix exactly.
// When IsAggregate is true, the entry matches prefixes covered by Prefix
// whose mask length is within [AggregateLow, AggregateHi] inclusive.
type Entry struct {
	Prefix       netip.Prefix
	IsAggregate  bool
	AggregateLow uint8
	AggregateHi  uint8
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
