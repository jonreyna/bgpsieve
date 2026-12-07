package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	nokiaMDDefaultASPathWidth  = 8
	nokiaMDDefaultOASPathWidth = 8
)

func nokiaMDSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorNokiaMD,
		DisplayName: "Nokia SR OS MD-CLI",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, nokiaMDDefaultASPathWidth},
			widthDefault{GenOASPath, nokiaMDDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		SupportsIPv6EACL:    true,
		Formatter:           Func(formatNokiaMD),
	}
}

func formatNokiaMD(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeNokiaMDPrefixList(ew, res, &o)

	case GenEACL:
		writeNokiaMDIPPrefixList(ew, res, &o)

	case GenASPath:
		writeNokiaMDASPath(ew, res, &o)

	case GenOASPath:
		writeNokiaMDOASPath(ew, res, &o)

	case GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Nokia SR OS MD-CLI does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: Nokia SR OS MD-CLI does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeNokiaMDPrefixList(ew *writeState, res *Result, o *Options) {

	ew.writeString("/configure policy-options\n")
	if !o.NoDelete {
		ew.printf("delete prefix-list %q\n", o.Name)
	}
	ew.printf("prefix-list %q {\n", o.Name)

	tree := res.primaryTree(o.IPv6)
	if tree != nil {
		for e := range tree.Entries() {
			writeNokiaMDPrefixEntry(ew, e)
		}
	}

	ew.writeString("}\n")
}

func writeNokiaMDPrefixEntry(ew *writeState, e radix.Entry) {

	if !e.IsAggregate {
		ew.printf("    prefix %s type exact {\n    }\n", e.Prefix)
		return
	}

	if int(e.AggregateLow) > e.Prefix.Bits() {
		ew.printf("    prefix %s type range {\n        start-length %d\n        end-length %d\n    }\n",
			e.Prefix, e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("    prefix %s type through {\n        through-length %d\n    }\n",
		e.Prefix, e.AggregateHi)
}

func writeNokiaMDIPPrefixList(ew *writeState, res *Result, o *Options) {

	afProto := "ip"
	if o.IPv6 {
		afProto = "ipv6"
	}

	ew.writeString("/configure filter match-list\n")
	if !o.NoDelete {
		ew.printf("delete %s-prefix-list %q\n", afProto, o.Name)
	}
	ew.printf("%s-prefix-list %q {\n", afProto, o.Name)

	tree := res.primaryTree(o.IPv6)
	if isTreeEmpty(tree) {
		ew.printf("# generated %s-prefix-list %s is empty\n", afProto, o.Name)
	} else {
		for e := range tree.Entries() {
			ew.printf("    prefix %s { }\n", e.Prefix)
		}
	}

	ew.writeString("}\n")
}

func writeNokiaMDASPath(ew *writeState, res *Result, o *Options) {

	ew.writeString("/configure policy-options\n")
	if !o.NoDelete {
		ew.printf("delete as-path-group %q\n", o.Name)
	}
	ew.printf("as-path-group %q {\n", o.Name)

	width := effectiveASWidth(o, nokiaMDDefaultASPathWidth)
	lineNo := 1

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("  entry %d {\n    expression \"%d+\"\n  }\n", lineNo, o.ASNumber)
		lineNo++
	}

	exprPrefix := ".*["
	if o.ASNumber != 0 {
		exprPrefix = fmt.Sprintf("%d.*[", o.ASNumber)
	}

	nc := 0
	for a := range res.ASNs.All() {
		if o.ASNumber != 0 && a == o.ASNumber {
			continue
		}

		writeNokiaMDASPathToken(ew, exprPrefix, uint64(a), &nc, &lineNo, width)
	}

	if nc > 0 {
		ew.writeString("]\"\n  }\n")
	}

	ew.writeString("}\n")
}

func writeNokiaMDOASPath(ew *writeState, res *Result, o *Options) {

	ew.writeString("/configure policy-options\n")
	if !o.NoDelete {
		ew.printf("delete as-path-group %q\n", o.Name)
	}
	ew.printf("as-path-group %q {\n", o.Name)

	width := effectiveASWidth(o, nokiaMDDefaultOASPathWidth)
	lineNo := 1

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("  entry %d {\n    expression \"%d+\"\n  }\n", lineNo, o.ASNumber)
		lineNo++
	}

	nc := 0
	for a := range res.ASNs.All() {
		if a == o.ASNumber {
			continue
		}

		writeNokiaMDASPathToken(ew, ".*[", uint64(a), &nc, &lineNo, width)
	}

	if nc > 0 {
		ew.writeString("]\"\n  }\n")
	}

	ew.writeString("}\n")
}

func writeNokiaMDASPathToken(ew *writeState, exprPrefix string, a uint64, nc, lineNo *int, width int) {

	if *nc == 0 {
		ew.printf("  entry %d {\n    expression \"%s%d", *lineNo, exprPrefix, a)
	} else {
		ew.writeByte(' ')
		ew.writeUint(a)
	}

	*nc++
	if width > 0 && *nc == width {
		ew.writeString("]\"\n  }\n")
		*nc = 0
		*lineNo++
	}
}
