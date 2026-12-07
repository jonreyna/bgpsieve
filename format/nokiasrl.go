package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

func nokiaSRLSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorNokiaSRL,
		DisplayName: "Nokia SR Linux",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
		},
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsIPv6EACL:    true,
		Formatter:           Func(formatNokiaSRL),
	}
}

func formatNokiaSRL(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeNokiaSRLPrefixSet(writeBuf, res, &options)

	case GenEACL:
		writeNokiaSRLACLFilter(writeBuf, res, &options)

	case GenRouteFilterList, GenASPath, GenOASPath, GenASSet, GenASList:
		return fmt.Errorf("%w: Nokia SR Linux does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: Nokia SR Linux does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeNokiaSRLPrefixSet(writer *writeState, res *Result, options *Options) {

	writer.writeString("/routing-policy\n")
	if !options.NoDelete {
		writer.printf("delete prefix-set \"%s\"\n", options.Name)
	}

	writer.printf("prefix-set \"%s\" {\n", options.Name)

	tree := res.primaryTree(options.IPv6)
	if !isTreeEmpty(tree) {
		for e := range tree.Entries() {
			writeNokiaSRLPrefixEntry(writer, e)
		}
	}

	writer.writeString("}\n")
}

func writeNokiaSRLPrefixEntry(writer *writeState, entry radix.Entry) {

	if !entry.IsAggregate {
		writer.printf("    prefix %s mask-length-range exact { }\n", entry.Prefix)
		return
	}

	low := max(int(entry.AggregateLow), entry.Prefix.Bits())
	writer.printf("    prefix %s mask-length-range %d..%d { }\n", entry.Prefix, low, entry.AggregateHi)
}

func writeNokiaSRLACLFilter(writer *writeState, res *Result, options *Options) {

	afChar := '4'
	if options.IPv6 {
		afChar = '6'
	}

	writer.writeString("/acl \n")
	if !options.NoDelete {
		writer.printf("delete ipv%c-filter \"%s\"\n", afChar, options.Name)
	}

	writer.printf("ipv%c-filter \"%s\" {\n", afChar, options.Name)

	tree := res.primaryTree(options.IPv6)
	if isTreeEmpty(tree) {
		writer.printf("# generated ipv%c-filter '%s' is empty\n", afChar, options.Name)
	} else {
		seq := 10
		for e := range tree.Entries() {
			writer.printf(" entry %d {\n  action { accept { } }\n  match { source-ip { prefix %s } } }\n", seq, e.Prefix)
			seq += 10
		}
	}

	writer.writeString("}\n")
}
