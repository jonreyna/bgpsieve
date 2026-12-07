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

func formatArista(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeAristaPrefixList(ew, res, &o)

	case GenEACL:
		if o.IPv6 {
			return fmt.Errorf("%w: Arista EOS extended ACLs do not support IPv6", ErrUnsupportedGeneration)
		}

		writeCiscoEACL(ew, res, &o)

	case GenASPath:
		writeCiscoASPath(ew, res, &o)

	case GenOASPath:
		writeCiscoOASPath(ew, res, &o)

	case GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Arista EOS does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: Arista EOS does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeAristaPrefixList(ew *writeState, res *Result, o *Options) {

	afProto := "ip"
	emptyPrefix := "0.0.0.0/0"
	if o.IPv6 {
		afProto = "ipv6"
		emptyPrefix = "::/0"
	}

	if !o.NoDelete {
		ew.printf("no %s prefix-list %s\n", afProto, o.Name)
	}

	tree := res.primaryTree(o.IPv6)
	if isTreeEmpty(tree) {
		ew.printf("! generated prefix-list %s is empty\n", o.Name)
		ew.printf("%s prefix-list %s\n   seq 1 deny %s\n", afProto, o.Name, emptyPrefix)
		return
	}

	ew.printf("%s prefix-list %s\n", afProto, o.Name)
	seq := 1
	for e := range tree.Entries() {
		writeAristaPrefixEntry(ew, seq, e)
		seq++
	}
}

func writeAristaPrefixEntry(ew *writeState, seq int, e radix.Entry) {

	if !e.IsAggregate {
		ew.printf("   seq %d permit %s\n", seq, e.Prefix)
		return
	}

	if int(e.AggregateLow) > e.Prefix.Bits() {
		ew.printf("   seq %d permit %s ge %d le %d\n", seq, e.Prefix, e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("   seq %d permit %s le %d\n", seq, e.Prefix, e.AggregateHi)
}
