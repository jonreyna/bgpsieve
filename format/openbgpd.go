package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const openBGPDDefaultASSetWidth = 8

func openBGPDSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorOpenBGPD,
		DisplayName: "OpenBGPD",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenASPath,
			GenOASPath,
			GenASSet,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASSet, openBGPDDefaultASSetWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList, GenEACL),
		SupportsRefine:      generationFlags(GenPrefixList, GenEACL),
		SupportsZeroASPath:  false,
		SupportsIPv6EACL:    true,
		Formatter:           Func(formatOpenBGPD),
	}
}

func formatOpenBGPD(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeOpenBGPDPrefixList(writeBuf, res, &options)

	case GenEACL:
		writeOpenBGPDPrefixSet(writeBuf, res, &options)

	case GenASPath:
		writeOpenBGPDASPath(writeBuf, res, &options, "from")

	case GenOASPath:
		writeOpenBGPDASPath(writeBuf, res, &options, "to")

	case GenASSet:
		writeOpenBGPDASSet(writeBuf, res, &options)

	case GenRouteFilterList, GenASList:
		return fmt.Errorf("%w: OpenBGPD does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: OpenBGPD does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeOpenBGPDPrefixList(writer *writeState, res *Result, options *Options) {

	tree := res.primaryTree(options.IPv6)
	empty := isTreeEmpty(tree)

	if empty {
		writer.printf("# generated prefix-list %s (AS %d) is empty\n", options.Name, options.ASNumber)
		if options.ASNumber == 0 {
			writer.writeString("# use -a <asn> to generate \"deny from ASN <asn>\" instead of this list\n")
		}
	}

	if !empty || options.ASNumber == 0 {
		if options.Name != DefaultName {
			writer.printf("%s=\"", options.Name)
		}

		writer.writeString("prefix { ")
		if tree != nil {
			for e := range tree.Entries() {
				writeOpenBGPDPrefixEntry(writer, e)
			}
		}

		writer.writeString("\n\t}")
		if options.Name != DefaultName {
			writer.writeByte('"')
		}

		writer.writeByte('\n')
		return
	}

	writer.printf("deny from AS %d\n", options.ASNumber)
}

func writeOpenBGPDPrefixSet(writer *writeState, res *Result, o *Options) {

	writer.printf("prefix-set %s {", o.Name)
	tree := res.primaryTree(o.IPv6)
	if tree != nil {
		for e := range tree.Entries() {
			writeOpenBGPDPrefixEntry(writer, e)
		}
	}

	writer.writeString("\n}\n")
}

func writeOpenBGPDPrefixEntry(writer *writeState, entry radix.Entry) {

	if !entry.IsAggregate {
		writer.printf("\n\t%s", entry.Prefix)
		return
	}

	if entry.AggregateLow == entry.AggregateHi {
		writer.printf("\n\t%s prefixlen = %d", entry.Prefix, entry.AggregateHi)
		return
	}

	low := max(entry.Prefix.Bits(), int(entry.AggregateLow))
	writer.printf("\n\t%s prefixlen %d - %d", entry.Prefix, low, entry.AggregateHi)
}

func writeOpenBGPDASPath(writer *writeState, res *Result, options *Options, dir string) {

	lines := 0
	if res.ASNs != nil {
		for a := range res.ASNs.All() {
			writer.printf("allow %s AS %d AS %d\n", dir, options.ASNumber, a)
			lines++
		}
	}

	if lines == 0 {
		writer.printf("deny %s AS %d\n", dir, options.ASNumber)
	}
}

func writeOpenBGPDASSet(writer *writeState, res *Result, o *Options) {

	writer.printf("as-set %s {", o.Name)

	width := effectiveASWidth(o, openBGPDDefaultASSetWidth)
	lineCount := 0
	if res.ASNs != nil {
		for a := range res.ASNs.All() {
			if lineCount == 0 {
				writer.printf("\n\t%d", a)
			} else {
				writer.printf(" %d", a)
			}

			lineCount++
			if width > 0 && lineCount == width {
				lineCount = 0
			}
		}
	}

	writer.writeString("\n}\n")
}
