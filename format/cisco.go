package format

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/radix"
)

const (
	ciscoDefaultASPathWidth  = 4
	ciscoDefaultOASPathWidth = 5
)

func ciscoSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorCisco,
		DisplayName: "Cisco IOS",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, ciscoDefaultASPathWidth},
			widthDefault{GenOASPath, ciscoDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList, GenEACL),
		SupportsRefine:      generationFlags(GenPrefixList, GenEACL),
		SupportsASDot:       true,
		SupportsSequence:    true,
		SupportsZeroASPath:  true,
		Formatter:           Func(formatCisco),
	}
}

func formatCisco(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

	if err := ctx.Err(); err != nil {
		return err
	}

	if res == nil {
		return ErrNilResult
	}

	o, err := normalizeOptions(opts)
	if err != nil {
		return err
	}

	ew := newWriteState(w)

	switch o.Generation {
	case GenPrefixList:
		writeCiscoPrefixList(ew, res, &o)

	case GenEACL:
		if o.IPv6 {
			return fmt.Errorf("%w: Cisco IOS extended ACLs do not support IPv6", ErrUnsupportedGeneration)
		}

		writeCiscoEACL(ew, res, &o)

	case GenASPath:
		writeCiscoASPath(ew, res, &o)

	case GenOASPath:
		writeCiscoOASPath(ew, res, &o)

	case GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Cisco IOS does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: Cisco IOS does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeCiscoPrefixList(ew *writeState, res *Result, o *Options) {

	afProto := "ip"
	emptyPrefix := "0.0.0.0/0"
	if o.IPv6 {
		afProto = "ipv6"
		emptyPrefix = "::/0"
	}

	if !o.NoDelete {
		ew.printf("no %s prefix-list %s\n", afProto, o.Name)
	}

	tree := res.primaryTree(o.IPv6)
	if isTreeEmpty(tree) {
		seqStr := ""
		if o.Sequence {
			seqStr = " seq 1"
		}

		ew.printf("! generated prefix-list %s is empty\n", o.Name)
		ew.printf("%s prefix-list %s%s deny %s\n", afProto, o.Name, seqStr, emptyPrefix)
		return
	}

	seq := 0
	if o.Sequence {
		seq = 1
	}

	for e := range tree.Entries() {
		seqStr := ""
		if seq > 0 {
			seqStr = fmt.Sprintf(" seq %d", seq)
			seq++
		}

		entryAF := "ip"
		if e.Prefix.Addr().Is6() {
			entryAF = "ipv6"
		}

		writeCiscoPrefixEntry(ew, entryAF, o.Name, seqStr, e)
	}
}

func writeCiscoPrefixEntry(ew *writeState, afProto, name, seqStr string, e radix.Entry) {

	if !e.IsAggregate {
		ew.printf("%s prefix-list %s%s permit %s\n", afProto, name, seqStr, e.Prefix)
		return
	}

	if int(e.AggregateLow) > e.Prefix.Bits() {
		ew.printf("%s prefix-list %s%s permit %s ge %d le %d\n",
			afProto, name, seqStr, e.Prefix, e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("%s prefix-list %s%s permit %s le %d\n",
		afProto, name, seqStr, e.Prefix, e.AggregateHi)
}

func writeCiscoEACL(ew *writeState, res *Result, o *Options) {

	if !o.NoDelete {
		ew.printf("no ip access-list extended %s\n", o.Name)
	}

	tree := res.V4
	if isTreeEmpty(tree) {
		ew.printf("! generated access-list %s is empty\n", o.Name)
		//nolint:dupword // Cisco IOS extended ACL syntax requires "deny any any".
		ew.printf("ip access-list extended %s deny any any\n", o.Name)
		return
	}

	ew.printf("ip access-list extended %s\n", o.Name)
	for e := range tree.Entries() {
		writeCiscoEACLEntry(ew, e)
	}
}

func writeCiscoEACLEntry(ew *writeState, e radix.Entry) {

	if !e.IsAggregate {
		// Uses radix.PrefixMask so /0 -> 0.0.0.0 and /32 -> 255.255.255.255
		// (fixing C bgpq3's /32 netmask bug).
		ew.printf(" permit ip host %s host %s\n", e.Prefix.Addr(), radix.PrefixMask(e.Prefix))
		return
	}

	pLen := uint32(e.Prefix.Bits()) //nolint:gosec // IPv4 prefix Bits is 0..32.
	lo := uint32(e.AggregateLow)
	hi := uint32(e.AggregateHi)

	wildAddr := ipv4SuffixMask(pLen) &^ ipv4SuffixMask(hi)
	netmask := ipv4PrefixMask(lo)
	wildMask := ipv4SuffixMask(lo) &^ ipv4SuffixMask(hi)

	if wildAddr != 0 {
		ew.printf(" permit ip %s %s ", e.Prefix.Addr(), uint32ToIPv4(wildAddr))
	} else {
		ew.printf(" permit ip host %s ", e.Prefix.Addr())
	}

	if wildMask != 0 {
		ew.printf("%s %s\n", uint32ToIPv4(netmask), uint32ToIPv4(wildMask))
	} else {
		ew.printf("host %s\n", uint32ToIPv4(netmask))
	}
}

func ipv4PrefixMask(bits uint32) uint32 {

	if bits == 0 {
		return 0
	}

	if bits >= 32 {
		return 0xffffffff
	}

	return 0xffffffff << (32 - bits)
}

func ipv4SuffixMask(bits uint32) uint32 {
	if bits >= 32 {
		return 0
	}

	return 0xffffffff >> bits
}

func uint32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func writeCiscoASPath(ew *writeState, res *Result, o *Options) {

	if !o.NoDelete {
		ew.printf("no ip as-path access-list %s\n", o.Name)
	}

	width := effectiveASWidth(o, ciscoDefaultASPathWidth)
	empty := true
	peerStr := formatCiscoASN(o.ASNumber, o.ASDot)

	if o.ASNumber > 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("ip as-path access-list %s permit ^%s(_%s)*$\n", o.Name, peerStr, peerStr)
		empty = false
	}

	linePrefix := ciscoAnyOriginLinePrefix(o)
	if o.ASNumber > 0 {
		linePrefix = fmt.Sprintf("ip as-path access-list %s permit ^%s(_[0-9]+)*_(", o.Name, peerStr)
	}

	nc := 0
	for a := range res.ASNs.All() {
		if o.ASNumber > 0 && a == o.ASNumber {
			continue
		}

		empty = false
		writeCiscoASPathToken(ew, linePrefix, formatCiscoASN(a, o.ASDot), &nc, width)
	}

	if nc > 0 {
		ew.writeString(")$\n")
	}

	if empty {
		ew.printf("ip as-path access-list %s deny .*\n", o.Name)
	}
}

// ciscoAnyOriginLinePrefix returns the start of a -f 0 line, which matches
// any path whose origin is in the list. Each ASN before the origin must be
// whole, so AS1100 doesn't match a list holding AS100. Bgpq3Format keeps C
// bgpq3's "^.*(" form, which does match it.
func ciscoAnyOriginLinePrefix(o *Options) string {

	if o.Bgpq3Format {
		return fmt.Sprintf("ip as-path access-list %s permit ^.*(", o.Name)
	}

	// Asdot paths hold dotted ASNs such as 3.10.
	digits := "[0-9]+"
	if o.ASDot {
		digits = "[0-9.]+"
	}

	return fmt.Sprintf("ip as-path access-list %s permit ^(%s_)*(", o.Name, digits)
}

func writeCiscoOASPath(ew *writeState, res *Result, o *Options) {

	if !o.NoDelete {
		ew.printf("no ip as-path access-list %s\n", o.Name)
	}

	width := effectiveASWidth(o, ciscoDefaultOASPathWidth)
	empty := true
	peerStr := formatCiscoASN(o.ASNumber, o.ASDot)

	if o.ASNumber > 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("ip as-path access-list %s permit ^(_%s)*$\n", o.Name, peerStr)
		empty = false
	}

	linePrefix := fmt.Sprintf("ip as-path access-list %s permit ^(_[0-9]+)*_(", o.Name)
	nc := 0
	for a := range res.ASNs.All() {
		if a == o.ASNumber {
			continue
		}

		empty = false
		writeCiscoASPathToken(ew, linePrefix, formatCiscoASN(a, o.ASDot), &nc, width)
	}

	if nc > 0 {
		ew.writeString(")$\n")
	}

	if empty {
		ew.printf("ip as-path access-list %s deny .*\n", o.Name)
	}
}

func writeCiscoASPathToken(ew *writeState, linePrefix, token string, nc *int, width int) {

	if *nc == 0 {
		ew.writeString(linePrefix)
		ew.writeString(token)
	} else {
		ew.writeByte('|')
		ew.writeString(token)
	}

	*nc++
	if width > 0 && *nc == width {
		ew.writeString(")$\n")
		*nc = 0
	}
}

func formatCiscoASN(a asn.ASN, asdot bool) string {
	if asdot {
		return a.FormatAsdot()
	}

	return a.FormatAsplain()
}
