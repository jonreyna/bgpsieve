package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	huaweiDefaultASPathWidth  = 8
	huaweiDefaultOASPathWidth = 8
)

func huaweiSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorHuawei,
		DisplayName: "Huawei VRP",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, huaweiDefaultASPathWidth},
			widthDefault{GenOASPath, huaweiDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		Formatter:           Func(formatHuawei),
	}
}

func formatHuawei(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeHuaweiPrefixList(writeBuf, res, &options)

	case GenASPath:
		writeHuaweiASPath(writeBuf, res, &options)

	case GenOASPath:
		writeHuaweiOASPath(writeBuf, res, &options)

	case GenEACL, GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Huawei does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: Huawei does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeHuaweiPrefixList(writer *writeState, res *Result, options *Options) {

	afProto := protoIPv4
	emptyPrefix := emptyPrefixV4
	if options.IPv6 {
		afProto = protoIPv6
		emptyPrefix = emptyPrefixV6
	}

	if !options.NoDelete {
		writer.printf("undo ip %s-prefix %s\n", afProto, options.Name)
	}

	tree := res.primaryTree(options.IPv6)
	if isTreeEmpty(tree) {
		writer.printf("ip %s-prefix %s deny %s\n", afProto, options.Name, emptyPrefix)
		return
	}

	for entry := range tree.Entries() {
		entryAF := protoIPv4
		if entry.Prefix.Addr().Is6() {
			entryAF = protoIPv6
		}

		writeHuaweiPrefixEntry(writer, entryAF, options.Name, entry)
	}
}

func writeHuaweiPrefixEntry(writer *writeState, afProto, name string, entry radix.Entry) {

	if !entry.IsAggregate {
		writer.printf("ip %s-prefix %s permit %s %d\n", afProto, name, entry.Prefix.Addr(), entry.Prefix.Bits())
		return
	}

	if int(entry.AggregateLow) > entry.Prefix.Bits() {
		writer.printf("ip %s-prefix %s permit %s %d greater-equal %d less-equal %d\n",
			afProto, name, entry.Prefix.Addr(), entry.Prefix.Bits(), entry.AggregateLow, entry.AggregateHi)
		return
	}

	writer.printf("ip %s-prefix %s permit %s %d less-equal %d\n",
		afProto, name, entry.Prefix.Addr(), entry.Prefix.Bits(), entry.AggregateHi)
}

func writeHuaweiASPath(writer *writeState, res *Result, options *Options) {

	if !options.NoDelete {
		writer.printf("undo ip as-path-filter %s\n", options.Name)
	}

	width := effectiveASWidth(options, huaweiDefaultASPathWidth)
	empty := true

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("ip as-path-filter %s permit ^%d(_%d)*$\n", options.Name, options.ASNumber, options.ASNumber)
		empty = false
	}

	linePrefix := fmt.Sprintf("ip as-path-filter %s permit ^.*_(", options.Name)
	if options.ASNumber != 0 {
		linePrefix = fmt.Sprintf("ip as-path-filter %s permit ^%d(_[0-9]+)*_(", options.Name, options.ASNumber)
	}

	lineCount := 0
	for first := range res.ASNs.All() {
		if options.ASNumber != 0 && first == options.ASNumber {
			continue
		}

		empty = false
		writeHuaweiASPathToken(writer, linePrefix, uint64(first), &lineCount, width)
	}

	if lineCount > 0 {
		writer.writeString(")$\n")
	}

	if empty {
		writer.printf("ip as-path-filter %s deny .*\n", options.Name)
	}
}

func writeHuaweiOASPath(writer *writeState, res *Result, options *Options) {

	if !options.NoDelete {
		writer.printf("undo ip as-path-filter %s\n", options.Name)
	}

	width := effectiveASWidth(options, huaweiDefaultOASPathWidth)
	empty := true

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("ip as-path-filter %s permit (_%d)*$\n", options.Name, options.ASNumber)
		empty = false
	}

	linePrefix := fmt.Sprintf("ip as-path-filter %s permit ^(_[0-9]+)*_(", options.Name)
	lineCount := 0
	for first := range res.ASNs.All() {
		if first == options.ASNumber {
			continue
		}

		empty = false
		writeHuaweiASPathToken(writer, linePrefix, uint64(first), &lineCount, width)
	}

	if lineCount > 0 {
		writer.writeString(")$\n")
	}

	if empty {
		writer.printf("ip as-path-filter %s deny .*\n", options.Name)
	}
}

func writeHuaweiASPathToken(writer *writeState, linePrefix string, asnNumber uint64, lineCount *int, width int) {

	if *lineCount == 0 {
		writer.writeString(linePrefix)
		writer.writeUint(asnNumber)
	} else {
		writer.writeByte('|')
		writer.writeUint(asnNumber)
	}

	*lineCount++
	if width > 0 && *lineCount == width {
		writer.writeString(")$\n")
		*lineCount = 0
	}
}
