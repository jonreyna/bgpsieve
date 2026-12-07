package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	nokiaDefaultASPathWidth  = 8
	nokiaDefaultOASPathWidth = 8
)

func nokiaSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorNokia,
		DisplayName: "Nokia SR OS Classic CLI",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, nokiaDefaultASPathWidth},
			widthDefault{GenOASPath, nokiaDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		SupportsIPv6EACL:    true,
		Formatter:           Func(formatNokia),
	}
}

func formatNokia(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeNokiaPrefixList(ew, res, &o)

	case GenEACL:
		writeNokiaIPPrefixList(ew, res, &o)

	case GenASPath:
		writeNokiaASPath(ew, res, &o)

	case GenOASPath:
		writeNokiaOASPath(ew, res, &o)

	case GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Nokia SR OS classic does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: Nokia SR OS classic does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeNokiaPrefixList(ew *writeState, res *Result, o *Options) {

	ew.writeString("configure router policy-options\nbegin\n")
	if !o.NoDelete {
		ew.printf("no prefix-list %q\n", o.Name)
	}
	ew.printf("prefix-list %q\n", o.Name)

	tree := res.primaryTree(o.IPv6)
	if tree != nil {
		for e := range tree.Entries() {
			writeNokiaPrefixEntry(ew, e)
		}
	}

	ew.writeString("exit\ncommit\n")
}

func writeNokiaPrefixEntry(ew *writeState, e radix.Entry) {

	if !e.IsAggregate {
		ew.printf("    prefix %s exact\n", e.Prefix)
		return
	}

	low := max(e.Prefix.Bits(), int(e.AggregateLow))
	ew.printf("    prefix %s prefix-length-range %d-%d\n", e.Prefix, low, e.AggregateHi)
}

func writeNokiaIPPrefixList(ew *writeState, res *Result, o *Options) {

	afProto := "ip"
	if o.IPv6 {
		afProto = "ipv6"
	}

	ew.writeString("configure filter match-list\n")
	if !o.NoDelete {
		ew.printf("no %s-prefix-list %q\n", afProto, o.Name)
	}
	ew.printf("%s-prefix-list %q create\n", afProto, o.Name)

	tree := res.primaryTree(o.IPv6)
	if isTreeEmpty(tree) {
		ew.printf("# generated ip-prefix-list %s is empty\n", o.Name)
	} else {
		for e := range tree.Entries() {
			ew.printf("    prefix %s\n", e.Prefix)
		}
	}

	ew.writeString("exit\n")
}

func writeNokiaASPath(ew *writeState, res *Result, o *Options) {

	ew.writeString("configure router policy-options\nbegin\n")
	if !o.NoDelete {
		ew.printf("no as-path-group %q\n", o.Name)
	}
	ew.printf("as-path-group %q\n", o.Name)

	width := effectiveASWidth(o, nokiaDefaultASPathWidth)
	lineNo := 1

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("  entry %d expression \"%d+\"\n", lineNo, o.ASNumber)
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

		writeNokiaASPathToken(ew, exprPrefix, uint64(a), &nc, &lineNo, width)
	}

	if nc > 0 {
		ew.writeString("]\"\n")
	}

	ew.writeString("exit\ncommit\n")
}

func writeNokiaOASPath(ew *writeState, res *Result, o *Options) {

	ew.writeString("configure router policy-options\nbegin\n")
	if !o.NoDelete {
		ew.printf("no as-path-group %q\n", o.Name)
	}
	ew.printf("as-path-group %q\n", o.Name)

	width := effectiveASWidth(o, nokiaDefaultOASPathWidth)
	lineNo := 1

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("  entry %d expression \"%d+\"\n", lineNo, o.ASNumber)
		lineNo++
	}

	nc := 0
	for a := range res.ASNs.All() {
		if a == o.ASNumber {
			continue
		}

		writeNokiaASPathToken(ew, ".*[", uint64(a), &nc, &lineNo, width)
	}

	if nc > 0 {
		ew.writeString("]\"\n")
	}

	if !o.NokiaOASPathOmitCommit {
		ew.writeString("exit\ncommit\n")
	}
}

func writeNokiaASPathToken(ew *writeState, exprPrefix string, a uint64, nc, lineNo *int, width int) {

	if *nc == 0 {
		ew.printf("  entry %d expression \"%s%d", *lineNo, exprPrefix, a)
	} else {
		ew.writeByte(' ')
		ew.writeUint(a)
	}

	*nc++
	if width > 0 && *nc == width {
		ew.writeString("]\"\n")
		*nc = 0
		*lineNo++
	}
}
