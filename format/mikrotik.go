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

func formatMikroTik(ctx context.Context, w io.Writer, res *Result, opts *Options, v7 bool) error {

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

	if o.Generation != GenPrefixList {
		return fmt.Errorf("%w: MikroTik RouterOS does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	ew := newWriteState(w)
	tree := res.primaryTree(o.IPv6)
	if isTreeEmpty(tree) {
		ew.printf("# generated prefix-list %s is empty\n", o.Name)
		return ew.flush()
	}

	for e := range tree.Entries() {
		afTag := "V4"
		if e.Prefix.Addr().Is6() {
			afTag = "V6"
		}

		if v7 {
			writeMikroTik7Entry(ew, o.Name, afTag, e)
		} else {
			writeMikroTik6Entry(ew, o.Name, afTag, e)
		}
	}

	return ew.flush()
}

func writeMikroTik6Entry(ew *writeState, name, afTag string, e radix.Entry) {

	if e.IsAggregate {
		ew.printf("/routing filter add action=accept chain=\"%s-%s\" prefix=%s prefix-length=%d-%d\n",
			name, afTag, e.Prefix, e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("/routing filter add action=accept chain=\"%s-%s\" prefix=%s\n", name, afTag, e.Prefix)
}

func writeMikroTik7Entry(ew *writeState, name, afTag string, e radix.Entry) {

	if e.IsAggregate {
		ew.printf("/routing filter rule add chain=\"%s-%s\" rule=\"if (dst in %s && dst-len in %d-%d) {accept}\"\n",
			name, afTag, e.Prefix, e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("/routing filter rule add chain=\"%s-%s\" rule=\"if (dst==%s) {accept}\"\n", name, afTag, e.Prefix)
}
