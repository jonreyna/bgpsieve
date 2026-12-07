package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

func mikrotik6Spec() VendorSpec {

	return VendorSpec{
		Vendor:               VendorMikroTik6,
		DisplayName:          "MikroTik RouterOS v6",
		SupportedGenerations: []Generation{GenPrefixList},
		SupportsAggregation:  generationFlags(GenPrefixList),
		SupportsRefine:       generationFlags(GenPrefixList),
		Formatter:            Func(formatMikroTik6),
	}
}

func mikrotik7Spec() VendorSpec {

	return VendorSpec{
		Vendor:               VendorMikroTik7,
		DisplayName:          "MikroTik RouterOS v7",
		SupportedGenerations: []Generation{GenPrefixList},
		SupportsAggregation:  generationFlags(GenPrefixList),
		SupportsRefine:       generationFlags(GenPrefixList),
		Formatter:            Func(formatMikroTik7),
	}
}

func formatMikroTik6(ctx context.Context, w io.Writer, res *Result, opts *Options) error {
	return formatMikroTik(ctx, w, res, opts, false)
}

func formatMikroTik7(ctx context.Context, w io.Writer, res *Result, opts *Options) error {
	return formatMikroTik(ctx, w, res, opts, true)
}

func formatMikroTik(ctx context.Context, writer io.Writer, res *Result, opts *Options, v7Val bool) error {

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

	if options.Generation != GenPrefixList {
		return fmt.Errorf("%w: MikroTik RouterOS does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	writeBuf := newWriteState(writer)
	tree := res.primaryTree(options.IPv6)
	if isTreeEmpty(tree) {
		writeBuf.printf("# generated prefix-list %s is empty\n", options.Name)
		return writeBuf.flush()
	}

	for entry := range tree.Entries() {
		afTag := "V4"
		if entry.Prefix.Addr().Is6() {
			afTag = "V6"
		}

		if v7Val {
			writeMikroTik7Entry(writeBuf, options.Name, afTag, entry)
		} else {
			writeMikroTik6Entry(writeBuf, options.Name, afTag, entry)
		}
	}

	return writeBuf.flush()
}

func writeMikroTik6Entry(writer *writeState, name, afTag string, entry radix.Entry) {

	if entry.IsAggregate {
		writer.printf("/routing filter add action=accept chain=\"%s-%s\" prefix=%s prefix-length=%d-%d\n",
			name, afTag, entry.Prefix, entry.AggregateLow, entry.AggregateHi)
		return
	}

	writer.printf("/routing filter add action=accept chain=\"%s-%s\" prefix=%s\n", name, afTag, entry.Prefix)
}

func writeMikroTik7Entry(writer *writeState, name, afTag string, entry radix.Entry) {

	if entry.IsAggregate {
		writer.printf("/routing filter rule add chain=\"%s-%s\" rule=\"if (dst in %s && dst-len in %d-%d) {accept}\"\n",
			name, afTag, entry.Prefix, entry.AggregateLow, entry.AggregateHi)
		return
	}

	writer.printf("/routing filter rule add chain=\"%s-%s\" rule=\"if (dst==%s) {accept}\"\n", name, afTag, entry.Prefix)
}
