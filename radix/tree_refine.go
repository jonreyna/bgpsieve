package radix

import "net/netip"

// Refine enables matching more-specific routes up to mask length maxLen
// (matching bgpq3's -R option). Active prefixes shorter than maxLen become
// aggregate ranges [prefixLen, maxLen] and covered descendants with mask
// length <= maxLen are marked as glue. Existing prefixes longer than maxLen
// are preserved untouched.
func (tree *Tree) Refine(maxLen uint8) { tree.RefineCapped(maxLen, nil) }

// RefineCapped is [Tree.Refine] with a cap for each entry: an entry's range
// ends at the smaller of maxLen and limit(entry prefix), and an entry whose
// cap is not longer than its own length stays exact. A more-specific entry
// whose own range reaches past its ancestor's keeps a range of its own. A nil
// limit makes RefineCapped the same as Refine.
func (tree *Tree) RefineCapped(maxLen uint8, limit func(netip.Prefix) uint8) {

	if tree == nil || tree.root == nil {
		return
	}

	refineCap{maxLen: maxLen, limit: limit}.refineNode(tree.root)
}

// RefineLow sets the lower bound of more-specific matching to minLen
// (matching bgpq3's -r option). Active prefixes with length <= minLen receive
// AggregateLow = minLen (and AggregateHi = 32 or 128 if not already set by
// [Tree.Refine]), and covered descendants with mask length <= minLen are
// marked as glue.
func (tree *Tree) RefineLow(minLen uint8) { tree.RefineLowCapped(minLen, nil) }

// RefineLowCapped is [Tree.RefineLow] with a cap for each entry: an entry's
// AggregateHi is at most limit(entry prefix), and an entry whose cap falls
// below minLen matches nothing and is removed. A nil limit makes
// RefineLowCapped the same as RefineLow.
func (tree *Tree) RefineLowCapped(minLen uint8, limit func(netip.Prefix) uint8) {

	if tree == nil || tree.root == nil {
		return
	}

	maxBits := uint8(ipv4Bits)
	if tree.ipv6 {
		maxBits = ipv6Bits
	}

	refineCap{maxLen: maxBits, limit: limit}.refineLowNode(tree.root, minLen)
}

var (
	//nolint:gochecknoglobals // immutable IANA IPv4 bogon prefix table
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

	//nolint:gochecknoglobals // immutable IANA IPv6 bogon prefix table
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
func IsBogon(prefix netip.Prefix) bool {

	if !prefix.IsValid() {
		return false
	}

	prefix = prefix.Masked()
	if prefix.Bits() == 0 {
		return true
	}

	list := ipv4Bogons
	if prefix.Addr().Is6() {
		list = ipv6Bogons
	}

	for _, bogon := range list {
		if prefix.Bits() >= bogon.Bits() && bogon.Contains(prefix.Addr()) {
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
func (tree *Tree) StripBogons() int {

	if tree == nil || tree.root == nil {
		return 0
	}

	var toDelete []netip.Prefix
	for e := range tree.Entries() {
		if IsBogon(e.Prefix) {
			toDelete = append(toDelete, e.Prefix)
		}
	}

	removed := 0
	for _, p := range toDelete {
		if tree.Delete(p) {
			removed++
		}
	}

	return removed
}
