package format

import (
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/radix"
)

// Result carries the transformed prefix trees and ASN set to be rendered by an
// [Interface].
type Result struct {
	// V4 contains the IPv4 prefix tree, or nil if IPv4 prefixes were not generated.
	V4 *radix.Tree
	// V6 contains the IPv6 prefix tree, or nil if IPv6 prefixes were not generated.
	V6 *radix.Tree
	// ASNs contains the expanded 32-bit ASN set, or nil if ASNs were not generated.
	ASNs *asn.Set
}

func (r *Result) primaryTree(ipv6 bool) *radix.Tree {
	if ipv6 {
		return r.V6
	}

	return r.V4
}

func (r *Result) isPrefixEmpty(opts *Options) bool {

	if opts.MixedAF {
		return isTreeEmpty(r.V4) && isTreeEmpty(r.V6)
	}

	return isTreeEmpty(r.primaryTree(opts.IPv6))
}

func isTreeEmpty(t *radix.Tree) bool {
	return t == nil || t.Len() == 0
}
