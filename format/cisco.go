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

func formatCisco(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

	if err := ctx.Err(); err != nil {
		return err
	}

	if res == nil {
		return ErrNilResult
	}

	options, err := normalizeOptions(opts)
	if err != nil {
		return err
	}

	writeBuf := newWriteState(writer)

	switch options.Generation {
	case GenPrefixList:
		writeCiscoPrefixList(writeBuf, res, &options)

	case GenEACL:
		if options.IPv6 {
			return fmt.Errorf("%w: Cisco IOS extended ACLs do not support IPv6", ErrUnsupportedGeneration)
		}

		writeCiscoEACL(writeBuf, res, &options)

	case GenASPath:
		writeCiscoASPath(writeBuf, res, &options)

	case GenOASPath:
		writeCiscoOASPath(writeBuf, res, &options)

	case GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Cisco IOS does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: Cisco IOS does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeCiscoPrefixList(writer *writeState, res *Result, options *Options) {

	afProto := protoIPv4
	emptyPrefix := emptyPrefixV4
	if options.IPv6 {
		afProto = protoIPv6
		emptyPrefix = emptyPrefixV6
	}

	if !options.NoDelete {
		writer.printf("no %s prefix-list %s\n", afProto, options.Name)
	}

	tree := res.primaryTree(options.IPv6)
	if isTreeEmpty(tree) {
		seqStr := ""
		if options.Sequence {
			seqStr = " seq 1"
		}

		writer.printf("! generated prefix-list %s is empty\n", options.Name)
		writer.printf("%s prefix-list %s%s deny %s\n", afProto, options.Name, seqStr, emptyPrefix)
		return
	}

	seq := 0
	if options.Sequence {
		seq = 1
	}

	for entry := range tree.Entries() {
		seqStr := ""
		if seq > 0 {
			seqStr = fmt.Sprintf(" seq %d", seq)
			seq++
		}

		entryAF := protoIPv4
		if entry.Prefix.Addr().Is6() {
			entryAF = protoIPv6
		}

		writeCiscoPrefixEntry(writer, entryAF, options.Name, seqStr, entry)
	}
}

func writeCiscoPrefixEntry(writer *writeState, afProto, name, seqStr string, entry radix.Entry) {

	if !entry.IsAggregate {
		writer.printf("%s prefix-list %s%s permit %s\n", afProto, name, seqStr, entry.Prefix)
		return
	}

	if int(entry.AggregateLow) > entry.Prefix.Bits() {
		writer.printf("%s prefix-list %s%s permit %s ge %d le %d\n",
			afProto, name, seqStr, entry.Prefix, entry.AggregateLow, entry.AggregateHi)
		return
	}

	writer.printf("%s prefix-list %s%s permit %s le %d\n",
		afProto, name, seqStr, entry.Prefix, entry.AggregateHi)
}

func writeCiscoEACL(writer *writeState, res *Result, options *Options) {

	if !options.NoDelete {
		writer.printf("no ip access-list extended %s\n", options.Name)
	}

	tree := res.V4
	if isTreeEmpty(tree) {
		writer.printf("! generated access-list %s is empty\n", options.Name)
		//nolint:dupword // Cisco IOS extended ACL syntax requires "deny any any".
		writer.printf("ip access-list extended %s deny any any\n", options.Name)
		return
	}

	writer.printf("ip access-list extended %s\n", options.Name)
	for e := range tree.Entries() {
		writeCiscoEACLEntry(writer, e)
	}
}

func writeCiscoEACLEntry(writer *writeState, entry radix.Entry) {

	if !entry.IsAggregate {
		// Uses radix.PrefixMask so /0 -> 0.0.0.0 and /32 -> 255.255.255.255
		// (fixing C bgpq3's /32 netmask bug).
		writer.printf(" permit ip host %s host %s\n", entry.Prefix.Addr(), radix.PrefixMask(entry.Prefix))
		return
	}

	pLen := uint32(entry.Prefix.Bits()) //nolint:gosec // IPv4 prefix Bits is 0..32.
	lo := uint32(entry.AggregateLow)
	hi := uint32(entry.AggregateHi)

	wildAddr := ipv4SuffixMask(pLen) &^ ipv4SuffixMask(hi)
	netmask := ipv4PrefixMask(lo)
	wildMask := ipv4SuffixMask(lo) &^ ipv4SuffixMask(hi)

	if wildAddr != 0 {
		writer.printf(" permit ip %s %s ", entry.Prefix.Addr(), uint32ToIPv4(wildAddr))
	} else {
		writer.printf(" permit ip host %s ", entry.Prefix.Addr())
	}

	if wildMask != 0 {
		writer.printf("%s %s\n", uint32ToIPv4(netmask), uint32ToIPv4(wildMask))
	} else {
		writer.printf("host %s\n", uint32ToIPv4(netmask))
	}
}

const (
	ipv4Bits     = 32
	ipv4FullMask = 0xffffffff
)

func ipv4PrefixMask(bits uint32) uint32 {

	if bits == 0 {
		return 0
	}

	if bits >= ipv4Bits {
		return ipv4FullMask
	}

	return ipv4FullMask << (ipv4Bits - bits)
}

func ipv4SuffixMask(bits uint32) uint32 {

	if bits >= ipv4Bits {
		return 0
	}

	return ipv4FullMask >> bits
}

func uint32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func writeCiscoASPath(writer *writeState, res *Result, options *Options) {

	if !options.NoDelete {
		writer.printf("no ip as-path access-list %s\n", options.Name)
	}

	width := effectiveASWidth(options, ciscoDefaultASPathWidth)
	empty := true
	peerStr := formatCiscoASN(options.ASNumber, options.ASDot)

	if options.ASNumber > 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("ip as-path access-list %s permit ^%s(_%s)*$\n", options.Name, peerStr, peerStr)
		empty = false
	}

	linePrefix := ciscoAnyOriginLinePrefix(options)
	if options.ASNumber > 0 {
		linePrefix = fmt.Sprintf("ip as-path access-list %s permit ^%s(_[0-9]+)*_(", options.Name, peerStr)
	}

	lineCount := 0
	for first := range res.ASNs.All() {
		if options.ASNumber > 0 && first == options.ASNumber {
			continue
		}

		empty = false
		writeCiscoASPathToken(writer, linePrefix, formatCiscoASN(first, options.ASDot), &lineCount, width)
	}

	if lineCount > 0 {
		writer.writeString(")$\n")
	}

	if empty {
		writer.printf("ip as-path access-list %s deny .*\n", options.Name)
	}
}

// ciscoAnyOriginLinePrefix returns the start of a -f 0 line, which matches
// any path whose origin is in the list. Each ASN before the origin must be
// whole, so AS1100 doesn't match a list holding AS100. Bgpq3Format keeps C
// bgpq3's "^.*(" form, which does match it.
func ciscoAnyOriginLinePrefix(options *Options) string {

	if options.Compat == CompatBgpq3 {
		return fmt.Sprintf("ip as-path access-list %s permit ^.*(", options.Name)
	}

	// Asdot paths hold dotted ASNs such as 3.10.
	digits := "[0-9]+"
	if options.ASDot {
		digits = "[0-9.]+"
	}

	return fmt.Sprintf("ip as-path access-list %s permit ^(%s_)*(", options.Name, digits)
}

func writeCiscoOASPath(writer *writeState, res *Result, options *Options) {

	if !options.NoDelete {
		writer.printf("no ip as-path access-list %s\n", options.Name)
	}

	width := effectiveASWidth(options, ciscoDefaultOASPathWidth)
	empty := true
	peerStr := formatCiscoASN(options.ASNumber, options.ASDot)

	if options.ASNumber > 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("ip as-path access-list %s permit ^(_%s)*$\n", options.Name, peerStr)
		empty = false
	}

	linePrefix := fmt.Sprintf("ip as-path access-list %s permit ^(_[0-9]+)*_(", options.Name)
	lineCount := 0
	for first := range res.ASNs.All() {
		if first == options.ASNumber {
			continue
		}

		empty = false
		writeCiscoASPathToken(writer, linePrefix, formatCiscoASN(first, options.ASDot), &lineCount, width)
	}

	if lineCount > 0 {
		writer.writeString(")$\n")
	}

	if empty {
		writer.printf("ip as-path access-list %s deny .*\n", options.Name)
	}
}

func writeCiscoASPathToken(writer *writeState, linePrefix, token string, lineCount *int, width int) {

	if *lineCount == 0 {
		writer.writeString(linePrefix)
		writer.writeString(token)
	} else {
		writer.writeByte('|')
		writer.writeString(token)
	}

	*lineCount++
	if width > 0 && *lineCount == width {
		writer.writeString(")$\n")
		*lineCount = 0
	}
}

func formatCiscoASN(value asn.ASN, asdot bool) string {

	if asdot {
		return value.FormatAsdot()
	}

	return value.FormatAsplain()
}
