package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	ciscoXRDefaultASPathWidth  = 6
	ciscoXRDefaultOASPathWidth = 7
)

func ciscoXRSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorCiscoXR,
		DisplayName: "Cisco IOS XR",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenASPath,
			GenOASPath,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, ciscoXRDefaultASPathWidth},
			widthDefault{GenOASPath, ciscoXRDefaultOASPathWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		Formatter:           Func(formatCiscoXR),
	}
}

func formatCiscoXR(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeCiscoXRPrefixList(ew, res, &o)

	case GenASPath:
		writeCiscoXRASPath(ew, res, &o)

	case GenOASPath:
		writeCiscoXROASPath(ew, res, &o)

	case GenEACL, GenRouteFilterList, GenASSet, GenASList:
		return fmt.Errorf("%w: Cisco IOS XR does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: Cisco IOS XR does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeCiscoXRPrefixList(ew *writeState, res *Result, o *Options) {

	if !o.NoDelete {
		ew.printf("no prefix-set %s\n", o.Name)
	}

	ew.printf("prefix-set %s\n", o.Name)

	tree := res.primaryTree(o.IPv6)
	needsComma := false
	if tree != nil {
		for e := range tree.Entries() {
			writeCiscoXRPrefixEntry(ew, e, needsComma, o.Bgpq4Format)
			needsComma = true
		}
	}

	ew.writeString("\nend-set\n")
}

func writeCiscoXRPrefixEntry(ew *writeState, e radix.Entry, needsComma, bgpq4Indent bool) {

	indent := "  "
	if bgpq4Indent {
		indent = " "
	}

	sep := indent
	if needsComma {
		sep = ",\n" + indent
	}

	if !e.IsAggregate {
		ew.printf("%s%s", sep, e.Prefix)
		return
	}

	if int(e.AggregateLow) > e.Prefix.Bits() {
		ew.printf("%s%s ge %d le %d", sep, e.Prefix, e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("%s%s le %d", sep, e.Prefix, e.AggregateHi)
}

func writeCiscoXRASPath(ew *writeState, res *Result, o *Options) {

	ew.printf("as-path-set %s", o.Name)

	width := effectiveASWidth(o, ciscoXRDefaultASPathWidth)
	comma := false

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("\n  ios-regex '^%d(_%d)*$'", o.ASNumber, o.ASNumber)
		comma = true
	}

	linePrefix := "\n  ios-regex '^([0-9]+_)*("
	if o.ASNumber != 0 {
		linePrefix = fmt.Sprintf("\n  ios-regex '^%d(_[0-9]+)*_(", o.ASNumber)
	}

	nc := 0
	for a := range res.ASNs.All() {
		if o.ASNumber != 0 && a == o.ASNumber {
			continue
		}

		writeCiscoXRASPathToken(ew, linePrefix, uint64(a), &comma, &nc, width)
	}

	if nc > 0 {
		ew.writeString(")$'")
	}

	ew.writeString("\nend-set\n")
}

func writeCiscoXROASPath(ew *writeState, res *Result, o *Options) {

	ew.printf("as-path-set %s", o.Name)

	width := effectiveASWidth(o, ciscoXRDefaultOASPathWidth)
	comma := false

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("\n  ios-regex '^(_%d)*$'", o.ASNumber)
		comma = true
	}

	nc := 0
	for a := range res.ASNs.All() {
		if a == o.ASNumber {
			continue
		}

		writeCiscoXRASPathToken(ew, "\n  ios-regex '^(_[0-9]+)*_(", uint64(a), &comma, &nc, width)
	}

	if nc > 0 {
		ew.writeString(")$'")
	}

	ew.writeString("\nend-set\n")
}

func writeCiscoXRASPathToken(ew *writeState, linePrefix string, a uint64, comma *bool, nc *int, width int) {

	if *nc == 0 {
		if *comma {
			ew.writeByte(',')
		}

		ew.writeString(linePrefix)
		ew.writeUint(a)
		*comma = true
	} else {
		ew.writeByte('|')
		ew.writeUint(a)
	}

	*nc++
	if width > 0 && *nc == width {
		ew.writeString(")$'")
		*nc = 0
	}
}
