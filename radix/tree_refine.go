// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package radix

import "net/netip"

// Refine enables matching more-specific routes up to mask length maxLen
// (matching bgpq3's -R option). Active prefixes shorter than maxLen become
// aggregate ranges [prefixLen, maxLen] and covered descendants with mask
// length <= maxLen are marked as glue. Existing prefixes longer than maxLen
// are preserved untouched.
func (t *Tree) Refine(maxLen uint8) {
	if t == nil || t.root == nil {
		return
	}

	refineNode(t.root, maxLen)
}

func refineNode(n *node, maxLen uint8) {

	nBits := uint8(n.prefix.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	switch {
	case !n.isGlue && nBits < maxLen:
		n.isAggregate = true
		n.aggregateLow = nBits
		n.aggregateHi = maxLen
		refineChildrenAfterGlue(n, maxLen)
	case n.isGlue || nBits == maxLen:
		if n.left != nil {
			refineNode(n.left, maxLen)
		}

		if n.right != nil {
			refineNode(n.right, maxLen)
		}
	}
}

func refineChildrenAfterGlue(n *node, maxLen uint8) {

	if n.left != nil {
		markGlueUpTo(n.left, maxLen)
		refineNode(n.left, maxLen)
	}

	if n.right != nil {
		markGlueUpTo(n.right, maxLen)
		refineNode(n.right, maxLen)
	}
}

// RefineLow sets the lower bound of more-specific matching to minLen
// (matching bgpq3's -r option). Active prefixes with length <= minLen receive
// AggregateLow = minLen (and AggregateHi = 32 or 128 if not already set by
// [Tree.Refine]), and covered descendants with mask length <= minLen are
// marked as glue.
func (t *Tree) RefineLow(minLen uint8) {

	if t == nil || t.root == nil {
		return
	}

	maxBits := uint8(32)
	if t.ipv6 {
		maxBits = 128
	}

	refineLowNode(t.root, minLen, maxBits)
}

func refineLowNode(n *node, minLen, maxBits uint8) {

	nBits := uint8(n.prefix.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	switch {
	case !n.isGlue && nBits <= minLen:
		if !n.isAggregate {
			n.isAggregate = true
			n.aggregateLow = minLen
			n.aggregateHi = maxBits
		} else {
			n.aggregateLow = minLen
		}

		if n.left != nil {
			markGlueUpTo(n.left, minLen)
			refineLowNode(n.left, minLen, maxBits)
		}

		if n.right != nil {
			markGlueUpTo(n.right, minLen)
			refineLowNode(n.right, minLen, maxBits)
		}

	case n.isGlue:
		if n.left != nil {
			refineLowNode(n.left, minLen, maxBits)
		}

		if n.right != nil {
			refineLowNode(n.right, minLen, maxBits)
		}
	}
}

func markGlueUpTo(n *node, maxLen uint8) {

	if uint8(n.prefix.Bits()) <= maxLen { //nolint:gosec // Masked prefix Bits is 0..128.
		n.isGlue = true
	}

	if n.left != nil {
		markGlueUpTo(n.left, maxLen)
	}

	if n.right != nil {
		markGlueUpTo(n.right, maxLen)
	}
}

var (
	ipv4Bogons = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
		netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918 private
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 shared CGNAT
		netip.MustParsePrefix("127.0.0.0/8"),     // RFC 1122 loopback
		netip.MustParsePrefix("169.254.0.0/16"),  // RFC 3927 link-local
		netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918 private
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918 private
		netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),     // RFC 5771 multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved & broadcast
	}

	ipv6Bogons = []netip.Prefix{
		netip.MustParsePrefix("::/8"),           // RFC 4291 unspecified, loopback, IPv4-mapped
		netip.MustParsePrefix("64:ff9b::/96"),   // RFC 6052 well-known NAT64
		netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 local-use NAT64
		netip.MustParsePrefix("100::/64"),       // RFC 6666 discard-only
		netip.MustParsePrefix("2001:2::/48"),    // RFC 5180 benchmarking
		netip.MustParsePrefix("2001:10::/28"),   // RFC 4843 deprecated ORCHID
		netip.MustParsePrefix("2001:db8::/32"),  // RFC 3849 documentation
		netip.MustParsePrefix("3fff::/20"),      // RFC 9637 documentation
		netip.MustParsePrefix("fc00::/7"),       // RFC 4193 unique local (ULA)
		netip.MustParsePrefix("fe80::/10"),      // RFC 4291 link-local
		netip.MustParsePrefix("fec0::/10"),      // RFC 3879 deprecated site-local
		netip.MustParsePrefix("ff00::/8"),       // RFC 4291 multicast
	}
)

// IsBogon reports whether p is a default route (0.0.0.0/0, ::/0) or falls
// within a standard IANA non-globally-routable martian/bogon range (RFC 1918,
// RFC 6598, RFC 5737, RFC 3849, RFC 9637, RFC 6890, loopback, link-local,
// ULA, multicast, and reserved space).
func IsBogon(p netip.Prefix) bool {

	if !p.IsValid() {
		return false
	}

	p = p.Masked()
	if p.Bits() == 0 {
		return true
	}

	list := ipv4Bogons
	if p.Addr().Is6() {
		list = ipv6Bogons
	}

	for _, bogon := range list {
		if p.Bits() >= bogon.Bits() && bogon.Contains(p.Addr()) {
			return true
		}
	}

	return false
}

// StripBogons removes all active default-route and martian/bogon prefixes from
// t (as classified by [IsBogon]) and returns the number of removed prefixes.
//
// StripBogons should be called on a raw tree prior to [Tree.Refine],
// [Tree.RefineLow], [Tree.Aggregate], or [Tree.HyperAggregate].
func (t *Tree) StripBogons() int {

	if t == nil || t.root == nil {
		return 0
	}

	var toDelete []netip.Prefix
	for e := range t.Entries() {
		if IsBogon(e.Prefix) {
			toDelete = append(toDelete, e.Prefix)
		}
	}

	removed := 0
	for _, p := range toDelete {
		if t.Delete(p) {
			removed++
		}
	}

	return removed
}
