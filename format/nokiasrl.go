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

func formatNokiaSRL(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

	if err := ctx.Err(); err != nil {
		return err
	}

	if res == nil {
		return ErrNilResult
	}

	o, err := normalizeOptions(opts)
	if err != nil {
		return err
	}

	ew := newWriteState(w)

	switch o.Generation {
	case GenPrefixList:
		writeNokiaSRLPrefixSet(ew, res, &o)

	case GenEACL:
		writeNokiaSRLACLFilter(ew, res, &o)

	case GenRouteFilterList, GenASPath, GenOASPath, GenASSet, GenASList:
		return fmt.Errorf("%w: Nokia SR Linux does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: Nokia SR Linux does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeNokiaSRLPrefixSet(ew *writeState, res *Result, o *Options) {

	ew.writeString("/routing-policy\n")
	if !o.NoDelete {
		ew.printf("delete prefix-set \"%s\"\n", o.Name)
	}
	ew.printf("prefix-set \"%s\" {\n", o.Name)

	tree := res.primaryTree(o.IPv6)
	if !isTreeEmpty(tree) {
		for e := range tree.Entries() {
			writeNokiaSRLPrefixEntry(ew, e)
		}
	}

	ew.writeString("}\n")
}

func writeNokiaSRLPrefixEntry(ew *writeState, e radix.Entry) {

	if !e.IsAggregate {
		ew.printf("    prefix %s mask-length-range exact { }\n", e.Prefix)
		return
	}

	low := max(int(e.AggregateLow), e.Prefix.Bits())
	ew.printf("    prefix %s mask-length-range %d..%d { }\n", e.Prefix, low, e.AggregateHi)
}

func writeNokiaSRLACLFilter(ew *writeState, res *Result, o *Options) {

	afChar := '4'
	if o.IPv6 {
		afChar = '6'
	}

	ew.writeString("/acl \n")
	if !o.NoDelete {
		ew.printf("delete ipv%c-filter \"%s\"\n", afChar, o.Name)
	}
	ew.printf("ipv%c-filter \"%s\" {\n", afChar, o.Name)

	tree := res.primaryTree(o.IPv6)
	if isTreeEmpty(tree) {
		ew.printf("# generated ipv%c-filter '%s' is empty\n", afChar, o.Name)
	} else {
		seq := 10
		for e := range tree.Entries() {
			ew.printf(" entry %d {\n  action { accept { } }\n  match { source-ip { prefix %s } } }\n", seq, e.Prefix)
			seq += 10
		}
	}

	ew.writeString("}\n")
}
