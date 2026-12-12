package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	ciscoXRDefaultASPathWidth  = 6
	ciscoXRDefaultOASPathWidth = 7
)

func ciscoXRSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorCiscoXR,
		DisplayName: "Cisco IOS XR",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, ciscoXRDefaultASPathWidth},
			widthDefault{GenOASPath, ciscoXRDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		Formatter:           Func(formatCiscoXR),
	}
}

func formatCiscoXR(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeCiscoXRPrefixList(writeBuf, res, &options)

	case GenASPath:
		writeCiscoXRASPath(writeBuf, res, &options)

	case GenOASPath:
		writeCiscoXROASPath(writeBuf, res, &options)

	case GenEACL, GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Cisco IOS XR does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: Cisco IOS XR does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeCiscoXRPrefixList(writer *writeState, res *Result, options *Options) {

	if !options.NoDelete {
		writer.printf("no prefix-set %s\n", options.Name)
	}

	writer.printf("prefix-set %s\n", options.Name)

	tree := res.primaryTree(options.IPv6)
	needsComma := false
	if tree != nil {
		for e := range tree.Entries() {
			writeCiscoXRPrefixEntry(writer, e, needsComma, options.Compat == CompatBgpq4)
			needsComma = true
		}
	}

	writer.writeString("\nend-set\n")
}

func writeCiscoXRPrefixEntry(writer *writeState, entry radix.Entry, needsComma, bgpq4Indent bool) {

	indent := "  "
	if bgpq4Indent {
		indent = " "
	}

	sep := indent
	if needsComma {
		sep = ",\n" + indent
	}

	if !entry.IsAggregate {
		writer.printf("%s%s", sep, entry.Prefix)
		return
	}

	if int(entry.AggregateLow) > entry.Prefix.Bits() {
		writer.printf("%s%s ge %d le %d", sep, entry.Prefix, entry.AggregateLow, entry.AggregateHi)
		return
	}

	writer.printf("%s%s le %d", sep, entry.Prefix, entry.AggregateHi)
}

func writeCiscoXRASPath(writer *writeState, res *Result, options *Options) {

	writer.printf("as-path-set %s", options.Name)

	width := effectiveASWidth(options, ciscoXRDefaultASPathWidth)
	comma := false

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("\n  ios-regex '^%d(_%d)*$'", options.ASNumber, options.ASNumber)
		comma = true
	}

	linePrefix := "\n  ios-regex '^([0-9]+_)*("
	if options.ASNumber != 0 {
		linePrefix = fmt.Sprintf("\n  ios-regex '^%d(_[0-9]+)*_(", options.ASNumber)
	}

	lineCount := 0
	for a := range res.ASNs.All() {
		if options.ASNumber != 0 && a == options.ASNumber {
			continue
		}

		writeCiscoXRASPathToken(writer, linePrefix, uint64(a), &comma, &lineCount, width)
	}

	if lineCount > 0 {
		writer.writeString(")$'")
	}

	writer.writeString("\nend-set\n")
}

func writeCiscoXROASPath(writer *writeState, res *Result, options *Options) {

	writer.printf("as-path-set %s", options.Name)

	width := effectiveASWidth(options, ciscoXRDefaultOASPathWidth)
	comma := false

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("\n  ios-regex '^(_%d)*$'", options.ASNumber)
		comma = true
	}

	lineCount := 0
	for a := range res.ASNs.All() {
		if a == options.ASNumber {
			continue
		}

		writeCiscoXRASPathToken(writer, "\n  ios-regex '^(_[0-9]+)*_(", uint64(a), &comma, &lineCount, width)
	}

	if lineCount > 0 {
		writer.writeString(")$'")
	}

	writer.writeString("\nend-set\n")
}

func writeCiscoXRASPathToken(
	writer *writeState,
	linePrefix string,
	asnNumber uint64,
	comma *bool,
	lineCount *int,
	width int,
) {

	if *lineCount == 0 {
		if *comma {
			writer.writeByte(',')
		}

		writer.writeString(linePrefix)
		writer.writeUint(asnNumber)
		*comma = true
	} else {
		writer.writeByte('|')
		writer.writeUint(asnNumber)
	}

	*lineCount++
	if width > 0 && *lineCount == width {
		writer.writeString(")$'")
		*lineCount = 0
	}
}
