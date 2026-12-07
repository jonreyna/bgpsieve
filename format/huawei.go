package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	huaweiDefaultASPathWidth  = 8
	huaweiDefaultOASPathWidth = 8
)

func huaweiSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorHuawei,
		DisplayName: "Huawei VRP",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, huaweiDefaultASPathWidth},
			widthDefault{GenOASPath, huaweiDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		Formatter:           Func(formatHuawei),
	}
}

func formatHuawei(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeHuaweiPrefixList(ew, res, &o)

	case GenASPath:
		writeHuaweiASPath(ew, res, &o)

	case GenOASPath:
		writeHuaweiOASPath(ew, res, &o)

	case GenEACL, GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Huawei does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: Huawei does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeHuaweiPrefixList(ew *writeState, res *Result, o *Options) {

	afProto := "ip"
	emptyPrefix := "0.0.0.0/0"
	if o.IPv6 {
		afProto = "ipv6"
		emptyPrefix = "::/0"
	}

	if !o.NoDelete {
		ew.printf("undo ip %s-prefix %s\n", afProto, o.Name)
	}

	tree := res.primaryTree(o.IPv6)
	if isTreeEmpty(tree) {
		ew.printf("ip %s-prefix %s deny %s\n", afProto, o.Name, emptyPrefix)
		return
	}

	for e := range tree.Entries() {
		entryAF := "ip"
		if e.Prefix.Addr().Is6() {
			entryAF = "ipv6"
		}

		writeHuaweiPrefixEntry(ew, entryAF, o.Name, e)
	}
}

func writeHuaweiPrefixEntry(ew *writeState, afProto, name string, e radix.Entry) {

	if !e.IsAggregate {
		ew.printf("ip %s-prefix %s permit %s %d\n", afProto, name, e.Prefix.Addr(), e.Prefix.Bits())
		return
	}

	if int(e.AggregateLow) > e.Prefix.Bits() {
		ew.printf("ip %s-prefix %s permit %s %d greater-equal %d less-equal %d\n",
			afProto, name, e.Prefix.Addr(), e.Prefix.Bits(), e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("ip %s-prefix %s permit %s %d less-equal %d\n",
		afProto, name, e.Prefix.Addr(), e.Prefix.Bits(), e.AggregateHi)
}

func writeHuaweiASPath(ew *writeState, res *Result, o *Options) {

	if !o.NoDelete {
		ew.printf("undo ip as-path-filter %s\n", o.Name)
	}

	width := effectiveASWidth(o, huaweiDefaultASPathWidth)
	empty := true

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("ip as-path-filter %s permit ^%d(_%d)*$\n", o.Name, o.ASNumber, o.ASNumber)
		empty = false
	}

	linePrefix := fmt.Sprintf("ip as-path-filter %s permit ^.*_(", o.Name)
	if o.ASNumber != 0 {
		linePrefix = fmt.Sprintf("ip as-path-filter %s permit ^%d(_[0-9]+)*_(", o.Name, o.ASNumber)
	}

	nc := 0
	for a := range res.ASNs.All() {
		if o.ASNumber != 0 && a == o.ASNumber {
			continue
		}

		empty = false
		writeHuaweiASPathToken(ew, linePrefix, uint64(a), &nc, width)
	}

	if nc > 0 {
		ew.writeString(")$\n")
	}

	if empty {
		ew.printf("ip as-path-filter %s deny .*\n", o.Name)
	}
}

func writeHuaweiOASPath(ew *writeState, res *Result, o *Options) {

	if !o.NoDelete {
		ew.printf("undo ip as-path-filter %s\n", o.Name)
	}

	width := effectiveASWidth(o, huaweiDefaultOASPathWidth)
	empty := true

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("ip as-path-filter %s permit (_%d)*$\n", o.Name, o.ASNumber)
		empty = false
	}

	linePrefix := fmt.Sprintf("ip as-path-filter %s permit ^(_[0-9]+)*_(", o.Name)
	nc := 0
	for a := range res.ASNs.All() {
		if a == o.ASNumber {
			continue
		}

		empty = false
		writeHuaweiASPathToken(ew, linePrefix, uint64(a), &nc, width)
	}

	if nc > 0 {
		ew.writeString(")$\n")
	}

	if empty {
		ew.printf("ip as-path-filter %s deny .*\n", o.Name)
	}
}

func writeHuaweiASPathToken(ew *writeState, linePrefix string, a uint64, nc *int, width int) {

	if *nc == 0 {
		ew.writeString(linePrefix)
		ew.writeUint(a)
	} else {
		ew.writeByte('|')
		ew.writeUint(a)
	}

	*nc++
	if width > 0 && *nc == width {
		ew.writeString(")$\n")
		*nc = 0
	}
}
