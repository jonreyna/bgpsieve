package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	birdDefaultASPathWidth = 10
	birdDefaultASSetWidth  = 8
)

func birdSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorBIRD,
		DisplayName: "BIRD",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenASPath,
			GenASSet,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, birdDefaultASPathWidth},
			widthDefault{GenASSet, birdDefaultASSetWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		Formatter:           Func(formatBIRD),
	}
}

func formatBIRD(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeBIRDPrefixList(ew, res, &o)

	case GenASPath, GenASSet:
		writeBIRDASList(ew, res, &o)

	case GenEACL, GenRouteFilterList, GenOASPath, GenASList:
		return fmt.Errorf("%w: BIRD does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: BIRD does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeBIRDPrefixList(ew *writeState, res *Result, o *Options) {

	tree := res.primaryTree(o.IPv6)
	if isTreeEmpty(tree) {
		return
	}

	ew.printf("%s = [", o.Name)

	needsComma := false
	for e := range tree.Entries() {
		writeBIRDPrefixEntry(ew, e, needsComma)
		needsComma = true
	}

	ew.writeString("\n];\n")
}

func writeBIRDPrefixEntry(ew *writeState, e radix.Entry, needsComma bool) {

	comma := ""
	if needsComma {
		comma = ","
	}

	if !e.IsAggregate {
		ew.printf("%s\n    %s", comma, e.Prefix)
		return
	}

	low := max(e.Prefix.Bits(), int(e.AggregateLow))
	ew.printf("%s\n    %s{%d,%d}", comma, e.Prefix, low, e.AggregateHi)
}

func writeBIRDASList(ew *writeState, res *Result, o *Options) {

	if o.Bgpq4Format {
		writeBIRDASListBgpq4(ew, res, o)
		return
	}

	if res.ASNs == nil || res.ASNs.Len() == 0 {
		return
	}

	defWidth := birdDefaultASPathWidth
	if o.Generation == GenASSet {
		defWidth = birdDefaultASSetWidth
	}

	width := effectiveASWidth(o, defWidth)
	ew.printf("%s = [", o.Name)

	first := true
	nc := 0
	for a := range res.ASNs.All() {
		if nc == 0 {
			if first {
				ew.printf("%d", a)
				first = false
			} else {
				ew.printf(",\n    %d", a)
			}
		} else {
			ew.printf(", %d", a)
		}

		nc++
		if width > 0 && nc == width {
			nc = 0
		}
	}

	ew.writeString("];\n")
}

func writeBIRDASListBgpq4(ew *writeState, res *Result, o *Options) {

	ew.printf("%s = [", o.Name)
	if res.ASNs == nil || res.ASNs.Len() == 0 {
		ew.writeString("];\n")
		return
	}

	width := effectiveASWidth(o, birdDefaultASSetWidth)
	needsComma := false
	nc := 0
	for a := range res.ASNs.All() {
		if nc == 0 {
			if needsComma {
				ew.writeByte(',')
			}

			ew.printf("\n    %d", a)
		} else {
			ew.printf(", %d", a)
		}

		needsComma = true
		nc++
		if width > 0 && nc == width {
			nc = 0
		}
	}

	ew.writeString("\n];\n")
}
