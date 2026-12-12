package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	birdDefaultASPathWidth = 10
	birdDefaultASSetWidth  = 8
)

func birdSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorBIRD,
		DisplayName: "BIRD",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenASPath,
			GenASSet,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, birdDefaultASPathWidth},
			widthDefault{GenASSet, birdDefaultASSetWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		Formatter:           Func(formatBIRD),
	}
}

func formatBIRD(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeBIRDPrefixList(writeBuf, res, &options)

	case GenASPath, GenASSet:
		writeBIRDASList(writeBuf, res, &options)

	case GenEACL, GenRouteFilterList, GenOASPath, GenASList:
		return fmt.Errorf("%w: BIRD does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: BIRD does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeBIRDPrefixList(writer *writeState, res *Result, options *Options) {

	tree := res.primaryTree(options.IPv6)
	if isTreeEmpty(tree) {
		return
	}

	writer.printf("%s = [", options.Name)

	needsComma := false
	for e := range tree.Entries() {
		writeBIRDPrefixEntry(writer, e, needsComma)
		needsComma = true
	}

	writer.writeString("\n];\n")
}

func writeBIRDPrefixEntry(writer *writeState, entry radix.Entry, needsComma bool) {

	comma := ""
	if needsComma {
		comma = ","
	}

	if !entry.IsAggregate {
		writer.printf("%s\n    %s", comma, entry.Prefix)
		return
	}

	low := max(entry.Prefix.Bits(), int(entry.AggregateLow))
	writer.printf("%s\n    %s{%d,%d}", comma, entry.Prefix, low, entry.AggregateHi)
}

func writeBIRDASList(writer *writeState, res *Result, options *Options) {

	if options.Compat == CompatBgpq4 {
		writeBIRDASListBgpq4(writer, res, options)
		return
	}

	if res.ASNs == nil || res.ASNs.Len() == 0 {
		return
	}

	defWidth := birdDefaultASPathWidth
	if options.Generation == GenASSet {
		defWidth = birdDefaultASSetWidth
	}

	width := effectiveASWidth(options, defWidth)
	writer.printf("%s = [", options.Name)

	first := true
	lineCount := 0
	for left := range res.ASNs.All() {
		if lineCount == 0 {
			if first {
				writer.printf("%d", left)
				first = false
			} else {
				writer.printf(",\n    %d", left)
			}
		} else {
			writer.printf(", %d", left)
		}

		lineCount++
		if width > 0 && lineCount == width {
			lineCount = 0
		}
	}

	writer.writeString("];\n")
}

func writeBIRDASListBgpq4(writer *writeState, res *Result, options *Options) {

	writer.printf("%s = [", options.Name)
	if res.ASNs == nil || res.ASNs.Len() == 0 {
		writer.writeString("];\n")
		return
	}

	width := effectiveASWidth(options, birdDefaultASSetWidth)
	needsComma := false
	lineCount := 0
	for first := range res.ASNs.All() {
		if lineCount == 0 {
			if needsComma {
				writer.writeByte(',')
			}

			writer.printf("\n    %d", first)
		} else {
			writer.printf(", %d", first)
		}

		needsComma = true
		lineCount++
		if width > 0 && lineCount == width {
			lineCount = 0
		}
	}

	writer.writeString("\n];\n")
}
