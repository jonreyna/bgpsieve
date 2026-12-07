package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	nokiaMDDefaultASPathWidth  = 8
	nokiaMDDefaultOASPathWidth = 8
)

func nokiaMDSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorNokiaMD,
		DisplayName: "Nokia SR OS MD-CLI",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, nokiaMDDefaultASPathWidth},
			widthDefault{GenOASPath, nokiaMDDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		SupportsIPv6EACL:    true,
		Formatter:           Func(formatNokiaMD),
	}
}

func formatNokiaMD(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeNokiaMDPrefixList(writeBuf, res, &options)

	case GenEACL:
		writeNokiaMDIPPrefixList(writeBuf, res, &options)

	case GenASPath:
		writeNokiaMDASPath(writeBuf, res, &options)

	case GenOASPath:
		writeNokiaMDOASPath(writeBuf, res, &options)

	case GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Nokia SR OS MD-CLI does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: Nokia SR OS MD-CLI does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeNokiaMDPrefixList(writer *writeState, res *Result, options *Options) {

	writer.writeString("/configure policy-options\n")
	if !options.NoDelete {
		writer.printf("delete prefix-list %q\n", options.Name)
	}

	writer.printf("prefix-list %q {\n", options.Name)

	tree := res.primaryTree(options.IPv6)
	if tree != nil {
		for e := range tree.Entries() {
			writeNokiaMDPrefixEntry(writer, e)
		}
	}

	writer.writeString("}\n")
}

func writeNokiaMDPrefixEntry(writer *writeState, entry radix.Entry) {

	if !entry.IsAggregate {
		writer.printf("    prefix %s type exact {\n    }\n", entry.Prefix)
		return
	}

	if int(entry.AggregateLow) > entry.Prefix.Bits() {
		writer.printf("    prefix %s type range {\n        start-length %d\n        end-length %d\n    }\n",
			entry.Prefix, entry.AggregateLow, entry.AggregateHi)
		return
	}

	writer.printf("    prefix %s type through {\n        through-length %d\n    }\n",
		entry.Prefix, entry.AggregateHi)
}

func writeNokiaMDIPPrefixList(writer *writeState, res *Result, options *Options) {

	afProto := "ip"
	if options.IPv6 {
		afProto = "ipv6"
	}

	writer.writeString("/configure filter match-list\n")
	if !options.NoDelete {
		writer.printf("delete %s-prefix-list %q\n", afProto, options.Name)
	}

	writer.printf("%s-prefix-list %q {\n", afProto, options.Name)

	tree := res.primaryTree(options.IPv6)
	if isTreeEmpty(tree) {
		writer.printf("# generated %s-prefix-list %s is empty\n", afProto, options.Name)
	} else {
		for e := range tree.Entries() {
			writer.printf("    prefix %s { }\n", e.Prefix)
		}
	}

	writer.writeString("}\n")
}

func writeNokiaMDASPath(writer *writeState, res *Result, options *Options) {

	writer.writeString("/configure policy-options\n")
	if !options.NoDelete {
		writer.printf("delete as-path-group %q\n", options.Name)
	}

	writer.printf("as-path-group %q {\n", options.Name)

	width := effectiveASWidth(options, nokiaMDDefaultASPathWidth)
	lineNo := 1

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("  entry %d {\n    expression \"%d+\"\n  }\n", lineNo, options.ASNumber)
		lineNo++
	}

	exprPrefix := ".*["
	if options.ASNumber != 0 {
		exprPrefix = fmt.Sprintf("%d.*[", options.ASNumber)
	}

	lineCount := 0
	for a := range res.ASNs.All() {
		if options.ASNumber != 0 && a == options.ASNumber {
			continue
		}

		writeNokiaMDASPathToken(writer, exprPrefix, uint64(a), &lineCount, &lineNo, width)
	}

	if lineCount > 0 {
		writer.writeString("]\"\n  }\n")
	}

	writer.writeString("}\n")
}

func writeNokiaMDOASPath(writer *writeState, res *Result, options *Options) {

	writer.writeString("/configure policy-options\n")
	if !options.NoDelete {
		writer.printf("delete as-path-group %q\n", options.Name)
	}

	writer.printf("as-path-group %q {\n", options.Name)

	width := effectiveASWidth(options, nokiaMDDefaultOASPathWidth)
	lineNo := 1

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("  entry %d {\n    expression \"%d+\"\n  }\n", lineNo, options.ASNumber)
		lineNo++
	}

	lineCount := 0
	for a := range res.ASNs.All() {
		if a == options.ASNumber {
			continue
		}

		writeNokiaMDASPathToken(writer, ".*[", uint64(a), &lineCount, &lineNo, width)
	}

	if lineCount > 0 {
		writer.writeString("]\"\n  }\n")
	}

	writer.writeString("}\n")
}

func writeNokiaMDASPathToken(writer *writeState, exprPrefix string, asnNumber uint64, lineCount, lineNo *int, width int) {

	if *lineCount == 0 {
		writer.printf("  entry %d {\n    expression \"%s%d", *lineNo, exprPrefix, asnNumber)
	} else {
		writer.writeByte(' ')
		writer.writeUint(asnNumber)
	}

	*lineCount++
	if width > 0 && *lineCount == width {
		writer.writeString("]\"\n  }\n")
		*lineCount = 0
		*lineNo++
	}
}
