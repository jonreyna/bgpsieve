package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	huaweiXPLDefaultASPathWidth  = 8
	huaweiXPLDefaultOASPathWidth = 8
)

func huaweiXPLSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorHuaweiXPL,
		DisplayName: "Huawei XPL",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, huaweiXPLDefaultASPathWidth},
			widthDefault{GenOASPath, huaweiXPLDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		Formatter:           Func(formatHuaweiXPL),
	}
}

func formatHuaweiXPL(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeHuaweiXPLPrefixList(writeBuf, res, &options)

	case GenASPath:
		writeHuaweiXPLASPath(writeBuf, res, &options)

	case GenOASPath:
		writeHuaweiXPLOASPath(writeBuf, res, &options)

	case GenEACL, GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Huawei XPL does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: Huawei XPL does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeHuaweiXPLPrefixList(writer *writeState, res *Result, options *Options) {

	afProto := protoIPv4
	if options.IPv6 {
		afProto = protoIPv6
	}

	if !options.NoDelete {
		writer.printf("no xpl %s-prefix-list %s\n", afProto, options.Name)
	}

	writer.printf("xpl %s-prefix-list %s\n", afProto, options.Name)

	tree := res.primaryTree(options.IPv6)
	if !isTreeEmpty(tree) {
		needsComma := false
		for e := range tree.Entries() {
			writeHuaweiXPLPrefixEntry(writer, e, needsComma)
			needsComma = true
		}
	}

	writer.writeString("\nend-list\n")
}

func writeHuaweiXPLPrefixEntry(writer *writeState, entry radix.Entry, needsComma bool) {

	sep := " "
	if needsComma {
		sep = ",\n "
	}

	if !entry.IsAggregate {
		writer.printf("%s %s %d", sep, entry.Prefix.Addr(), entry.Prefix.Bits())
		return
	}

	if int(entry.AggregateLow) > entry.Prefix.Bits() {
		writer.printf(
			"%s %s %d ge %d le %d",
			sep, entry.Prefix.Addr(), entry.Prefix.Bits(), entry.AggregateLow, entry.AggregateHi,
		)
		return
	}

	writer.printf("%s %s %d le %d", sep, entry.Prefix.Addr(), entry.Prefix.Bits(), entry.AggregateHi)
}

func writeHuaweiXPLASPath(writer *writeState, res *Result, options *Options) {

	writer.printf("xpl as-path-list %s", options.Name)
	width := effectiveASWidth(options, huaweiXPLDefaultASPathWidth)
	// bgpq4 1.17 starts with comma set (bgpq4_print_huawei_xpl_aspath), which
	// leaves a stray comma after the list name when the peer ASN isn't in the
	// set. Only bgpq4 mode keeps it.
	comma := options.Compat == CompatBgpq4

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("\n  regular ^%d(_%d)*$", options.ASNumber, options.ASNumber)
		comma = true
	}

	// With -f 0 there is no peer, so a line matches any path whose origin is
	// in the set, as Huawei VRP's -f 0 does.
	linePrefix := fmt.Sprintf("\n  regular ^%d(_[0-9]+)*_(", options.ASNumber)
	if options.ASNumber == 0 {
		linePrefix = "\n  regular ^.*_("
	}

	lineCount := 0
	for first := range res.ASNs.All() {
		if first == options.ASNumber {
			continue
		}

		if lineCount == 0 {
			if comma {
				writer.writeByte(',')
			}

			writer.printf("%s%d", linePrefix, first)
			comma = true
		} else {
			writer.printf("|%d", first)
		}

		lineCount++
		if width > 0 && lineCount == width {
			writer.writeString(")$")
			lineCount = 0
		}
	}

	if lineCount > 0 {
		writer.writeString(")$")
	}

	writer.writeString("\nend-list\n")
}

func writeHuaweiXPLOASPath(writer *writeState, res *Result, options *Options) {

	writer.printf("xpl as-path-list %s", options.Name)
	width := effectiveASWidth(options, huaweiXPLDefaultOASPathWidth)
	comma := false

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("\n  regular ^(_%d)*$", options.ASNumber)
		comma = true
	}

	lineCount := 0
	for first := range res.ASNs.All() {
		if first == options.ASNumber {
			continue
		}

		if lineCount == 0 {
			if comma {
				writer.writeByte(',')
			}

			writer.printf("\n  regular ^(_[0-9]+)*_(%d", first)
			comma = true
		} else {
			writer.printf("|%d", first)
		}

		lineCount++
		if width > 0 && lineCount == width {
			writer.writeString(")$")
			lineCount = 0
		}
	}

	if lineCount > 0 {
		writer.writeString(")$")
	}

	writer.writeString("\nend-list\n")
}
