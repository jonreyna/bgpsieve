package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	huaweiXPLDefaultASPathWidth  = 8
	huaweiXPLDefaultOASPathWidth = 8
)

func huaweiXPLSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorHuaweiXPL,
		DisplayName: "Huawei XPL",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, huaweiXPLDefaultASPathWidth},
			widthDefault{GenOASPath, huaweiXPLDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		Formatter:           Func(formatHuaweiXPL),
	}
}

func formatHuaweiXPL(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeHuaweiXPLPrefixList(ew, res, &o)

	case GenASPath:
		writeHuaweiXPLASPath(ew, res, &o)

	case GenOASPath:
		writeHuaweiXPLOASPath(ew, res, &o)

	case GenEACL, GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Huawei XPL does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: Huawei XPL does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeHuaweiXPLPrefixList(ew *writeState, res *Result, o *Options) {

	afProto := "ip"
	if o.IPv6 {
		afProto = "ipv6"
	}

	if !o.NoDelete {
		ew.printf("no xpl %s-prefix-list %s\n", afProto, o.Name)
	}

	ew.printf("xpl %s-prefix-list %s\n", afProto, o.Name)

	tree := res.primaryTree(o.IPv6)
	if !isTreeEmpty(tree) {
		needsComma := false
		for e := range tree.Entries() {
			writeHuaweiXPLPrefixEntry(ew, e, needsComma)
			needsComma = true
		}
	}

	ew.writeString("\nend-list\n")
}

func writeHuaweiXPLPrefixEntry(ew *writeState, e radix.Entry, needsComma bool) {

	sep := " "
	if needsComma {
		sep = ",\n "
	}

	if !e.IsAggregate {
		ew.printf("%s %s %d", sep, e.Prefix.Addr(), e.Prefix.Bits())
		return
	}

	if int(e.AggregateLow) > e.Prefix.Bits() {
		ew.printf("%s %s %d ge %d le %d", sep, e.Prefix.Addr(), e.Prefix.Bits(), e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("%s %s %d le %d", sep, e.Prefix.Addr(), e.Prefix.Bits(), e.AggregateHi)
}

func writeHuaweiXPLASPath(ew *writeState, res *Result, o *Options) {

	ew.printf("xpl as-path-list %s", o.Name)
	width := effectiveASWidth(o, huaweiXPLDefaultASPathWidth)
	// bgpq4 1.17 starts with comma set (bgpq4_print_huawei_xpl_aspath), which
	// leaves a stray comma after the list name when the peer ASN isn't in the
	// set. Only bgpq4 mode keeps it.
	comma := o.Bgpq4Format

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("\n  regular ^%d(_%d)*$", o.ASNumber, o.ASNumber)
		comma = true
	}

	// With -f 0 there is no peer, so a line matches any path whose origin is
	// in the set, as Huawei VRP's -f 0 does.
	linePrefix := fmt.Sprintf("\n  regular ^%d(_[0-9]+)*_(", o.ASNumber)
	if o.ASNumber == 0 {
		linePrefix = "\n  regular ^.*_("
	}

	nc := 0
	for a := range res.ASNs.All() {
		if a == o.ASNumber {
			continue
		}

		if nc == 0 {
			if comma {
				ew.writeByte(',')
			}

			ew.printf("%s%d", linePrefix, a)
			comma = true
		} else {
			ew.printf("|%d", a)
		}

		nc++
		if width > 0 && nc == width {
			ew.writeString(")$")
			nc = 0
		}
	}

	if nc > 0 {
		ew.writeString(")$")
	}

	ew.writeString("\nend-list\n")
}

func writeHuaweiXPLOASPath(ew *writeState, res *Result, o *Options) {

	ew.printf("xpl as-path-list %s", o.Name)
	width := effectiveASWidth(o, huaweiXPLDefaultOASPathWidth)
	comma := false

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("\n  regular ^(_%d)*$", o.ASNumber)
		comma = true
	}

	nc := 0
	for a := range res.ASNs.All() {
		if a == o.ASNumber {
			continue
		}

		if nc == 0 {
			if comma {
				ew.writeByte(',')
			}

			ew.printf("\n  regular ^(_[0-9]+)*_(%d", a)
			comma = true
		} else {
			ew.printf("|%d", a)
		}

		nc++
		if width > 0 && nc == width {
			ew.writeString(")$")
			nc = 0
		}
	}

	if nc > 0 {
		ew.writeString(")$")
	}

	ew.writeString("\nend-list\n")
}
