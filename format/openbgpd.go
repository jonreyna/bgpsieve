package format

import (
	"context"
	"fmt"
	"io"

	"github.com/jonreyna/bgpsieve/radix"
)

const openBGPDDefaultASSetWidth = 8

func openBGPDSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorOpenBGPD,
		DisplayName: "OpenBGPD",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenASPath,
			GenOASPath,
			GenASSet,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASSet, openBGPDDefaultASSetWidth},
		),
		SupportsAggregation: generationFlags(GenPrefixList, GenEACL),
		SupportsRefine:      generationFlags(GenPrefixList, GenEACL),
		SupportsZeroASPath:  false,
		SupportsIPv6EACL:    true,
		Formatter:           Func(formatOpenBGPD),
	}
}

func formatOpenBGPD(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeOpenBGPDPrefixList(ew, res, &o)

	case GenEACL:
		writeOpenBGPDPrefixSet(ew, res, &o)

	case GenASPath:
		writeOpenBGPDASPath(ew, res, &o, "from")

	case GenOASPath:
		writeOpenBGPDASPath(ew, res, &o, "to")

	case GenASSet:
		writeOpenBGPDASSet(ew, res, &o)

	case GenRouteFilterList, GenASList:
		return fmt.Errorf("%w: OpenBGPD does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: OpenBGPD does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeOpenBGPDPrefixList(ew *writeState, res *Result, o *Options) {

	tree := res.primaryTree(o.IPv6)
	empty := isTreeEmpty(tree)

	if empty {
		ew.printf("# generated prefix-list %s (AS %d) is empty\n", o.Name, o.ASNumber)
		if o.ASNumber == 0 {
			ew.writeString("# use -a <asn> to generate \"deny from ASN <asn>\" instead of this list\n")
		}
	}

	if !empty || o.ASNumber == 0 {
		if o.Name != DefaultName {
			ew.printf("%s=\"", o.Name)
		}

		ew.writeString("prefix { ")
		if tree != nil {
			for e := range tree.Entries() {
				writeOpenBGPDPrefixEntry(ew, e)
			}
		}

		ew.writeString("\n\t}")
		if o.Name != DefaultName {
			ew.writeByte('"')
		}

		ew.writeByte('\n')
		return
	}

	ew.printf("deny from AS %d\n", o.ASNumber)
}

func writeOpenBGPDPrefixSet(ew *writeState, res *Result, o *Options) {

	ew.printf("prefix-set %s {", o.Name)
	tree := res.primaryTree(o.IPv6)
	if tree != nil {
		for e := range tree.Entries() {
			writeOpenBGPDPrefixEntry(ew, e)
		}
	}

	ew.writeString("\n}\n")
}

func writeOpenBGPDPrefixEntry(ew *writeState, e radix.Entry) {

	if !e.IsAggregate {
		ew.printf("\n\t%s", e.Prefix)
		return
	}

	if e.AggregateLow == e.AggregateHi {
		ew.printf("\n\t%s prefixlen = %d", e.Prefix, e.AggregateHi)
		return
	}

	low := max(e.Prefix.Bits(), int(e.AggregateLow))
	ew.printf("\n\t%s prefixlen %d - %d", e.Prefix, low, e.AggregateHi)
}

func writeOpenBGPDASPath(ew *writeState, res *Result, o *Options, dir string) {

	lines := 0
	if res.ASNs != nil {
		for a := range res.ASNs.All() {
			ew.printf("allow %s AS %d AS %d\n", dir, o.ASNumber, a)
			lines++
		}
	}

	if lines == 0 {
		ew.printf("deny %s AS %d\n", dir, o.ASNumber)
	}
}

func writeOpenBGPDASSet(ew *writeState, res *Result, o *Options) {

	ew.printf("as-set %s {", o.Name)

	width := effectiveASWidth(o, openBGPDDefaultASSetWidth)
	nc := 0
	if res.ASNs != nil {
		for a := range res.ASNs.All() {
			if nc == 0 {
				ew.printf("\n\t%d", a)
			} else {
				ew.printf(" %d", a)
			}

			nc++
			if width > 0 && nc == width {
				nc = 0
			}
		}
	}

	ew.writeString("\n}\n")
}
