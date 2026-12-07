package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	aristaDefaultASPathWidth  = 4
	aristaDefaultOASPathWidth = 5
)

func aristaSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorArista,
		DisplayName: "Arista EOS",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, aristaDefaultASPathWidth},
			widthDefault{GenOASPath, aristaDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList, GenEACL),
		SupportsRefine:      generationFlags(GenPrefixList, GenEACL),
		SupportsSequence:    true,
		SupportsZeroASPath:  true,
		Formatter:           Func(formatArista),
	}
}

func formatArista(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeAristaPrefixList(writeBuf, res, &options)

	case GenEACL:
		if options.IPv6 {
			return fmt.Errorf("%w: Arista EOS extended ACLs do not support IPv6", ErrUnsupportedGeneration)
		}

		writeCiscoEACL(writeBuf, res, &options)

	case GenASPath:
		writeCiscoASPath(writeBuf, res, &options)

	case GenOASPath:
		writeCiscoOASPath(writeBuf, res, &options)

	case GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Arista EOS does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: Arista EOS does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeAristaPrefixList(writer *writeState, res *Result, options *Options) {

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
		writer.printf("! generated prefix-list %s is empty\n", options.Name)
		writer.printf("%s prefix-list %s\n   seq 1 deny %s\n", afProto, options.Name, emptyPrefix)
		return
	}

	writer.printf("%s prefix-list %s\n", afProto, options.Name)
	seq := 1
	for e := range tree.Entries() {
		writeAristaPrefixEntry(writer, seq, e)
		seq++
	}
}

func writeAristaPrefixEntry(writer *writeState, seq int, entry radix.Entry) {

	if !entry.IsAggregate {
		writer.printf("   seq %d permit %s\n", seq, entry.Prefix)
		return
	}

	if int(entry.AggregateLow) > entry.Prefix.Bits() {
		writer.printf("   seq %d permit %s ge %d le %d\n", seq, entry.Prefix, entry.AggregateLow, entry.AggregateHi)
		return
	}

	writer.printf("   seq %d permit %s le %d\n", seq, entry.Prefix, entry.AggregateHi)
}
