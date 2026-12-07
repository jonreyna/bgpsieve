package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	nokiaDefaultASPathWidth  = 8
	nokiaDefaultOASPathWidth = 8
)

func nokiaSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorNokia,
		DisplayName: "Nokia SR OS Classic CLI",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, nokiaDefaultASPathWidth},
			widthDefault{GenOASPath, nokiaDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		SupportsIPv6EACL:    true,
		Formatter:           Func(formatNokia),
	}
}

func formatNokia(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeNokiaPrefixList(writeBuf, res, &options)

	case GenEACL:
		writeNokiaIPPrefixList(writeBuf, res, &options)

	case GenASPath:
		writeNokiaASPath(writeBuf, res, &options)

	case GenOASPath:
		writeNokiaOASPath(writeBuf, res, &options)

	case GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Nokia SR OS classic does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: Nokia SR OS classic does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeNokiaPrefixList(writer *writeState, res *Result, options *Options) {

	writer.writeString("configure router policy-options\nbegin\n")
	if !options.NoDelete {
		writer.printf("no prefix-list %q\n", options.Name)
	}

	writer.printf("prefix-list %q\n", options.Name)

	tree := res.primaryTree(options.IPv6)
	if tree != nil {
		for e := range tree.Entries() {
			writeNokiaPrefixEntry(writer, e)
		}
	}

	writer.writeString("exit\ncommit\n")
}

func writeNokiaPrefixEntry(writer *writeState, entry radix.Entry) {

	if !entry.IsAggregate {
		writer.printf("    prefix %s exact\n", entry.Prefix)
		return
	}

	low := max(entry.Prefix.Bits(), int(entry.AggregateLow))
	writer.printf("    prefix %s prefix-length-range %d-%d\n", entry.Prefix, low, entry.AggregateHi)
}

func writeNokiaIPPrefixList(writer *writeState, res *Result, options *Options) {

	afProto := protoIPv4
	if options.IPv6 {
		afProto = protoIPv6
	}

	writer.writeString("configure filter match-list\n")
	if !options.NoDelete {
		writer.printf("no %s-prefix-list %q\n", afProto, options.Name)
	}

	writer.printf("%s-prefix-list %q create\n", afProto, options.Name)

	tree := res.primaryTree(options.IPv6)
	if isTreeEmpty(tree) {
		writer.printf("# generated ip-prefix-list %s is empty\n", options.Name)
	} else {
		for e := range tree.Entries() {
			writer.printf("    prefix %s\n", e.Prefix)
		}
	}

	writer.writeString("exit\n")
}

func writeNokiaASPath(writer *writeState, res *Result, options *Options) {

	writer.writeString("configure router policy-options\nbegin\n")
	if !options.NoDelete {
		writer.printf("no as-path-group %q\n", options.Name)
	}

	writer.printf("as-path-group %q\n", options.Name)

	width := effectiveASWidth(options, nokiaDefaultASPathWidth)
	writeNokiaASPathEntries(writer, res, options, width, false)

	writer.writeString("exit\ncommit\n")
}

func writeNokiaASPathEntries(writer *writeState, res *Result, options *Options, width int, mdSyntax bool) {

	lineNo := 1
	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		if mdSyntax {
			writer.printf("  entry %d {\n    expression \"%d+\"\n  }\n", lineNo, options.ASNumber)
		} else {
			writer.printf("  entry %d expression \"%d+\"\n", lineNo, options.ASNumber)
		}

		lineNo++
	}

	exprPrefix := ".*["
	if options.ASNumber != 0 {
		exprPrefix = fmt.Sprintf("%d.*[", options.ASNumber)
	}

	lineCount := 0
	for asnVal := range res.ASNs.All() {
		if options.ASNumber != 0 && asnVal == options.ASNumber {
			continue
		}

		if mdSyntax {
			writeNokiaMDASPathToken(writer, exprPrefix, uint64(asnVal), &lineCount, &lineNo, width)
		} else {
			writeNokiaASPathToken(writer, exprPrefix, uint64(asnVal), &lineCount, &lineNo, width)
		}
	}

	if lineCount > 0 {
		if mdSyntax {
			writer.writeString("]\"\n  }\n")
		} else {
			writer.writeString("]\"\n")
		}
	}
}

func writeNokiaOASPath(writer *writeState, res *Result, options *Options) {

	writer.writeString("configure router policy-options\nbegin\n")
	if !options.NoDelete {
		writer.printf("no as-path-group %q\n", options.Name)
	}

	writer.printf("as-path-group %q\n", options.Name)

	width := effectiveASWidth(options, nokiaDefaultOASPathWidth)
	lineNo := 1

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("  entry %d expression \"%d+\"\n", lineNo, options.ASNumber)
		lineNo++
	}

	lineCount := 0
	for a := range res.ASNs.All() {
		if a == options.ASNumber {
			continue
		}

		writeNokiaASPathToken(writer, ".*[", uint64(a), &lineCount, &lineNo, width)
	}

	if lineCount > 0 {
		writer.writeString("]\"\n")
	}

	if !options.NokiaOASPathOmitCommit {
		writer.writeString("exit\ncommit\n")
	}
}

func writeNokiaASPathToken(writer *writeState, exprPrefix string, asnNumber uint64, lineCount, lineNo *int, width int) {

	if *lineCount == 0 {
		writer.printf("  entry %d expression \"%s%d", *lineNo, exprPrefix, asnNumber)
	} else {
		writer.writeByte(' ')
		writer.writeUint(asnNumber)
	}

	*lineCount++
	if width > 0 && *lineCount == width {
		writer.writeString("]\"\n")
		*lineCount = 0
		*lineNo++
	}
}
