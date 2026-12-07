package format

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/radix"
)

const (
	juniperDefaultASPathWidth  = 8
	juniperDefaultOASPathWidth = 8
	juniperDefaultASSetWidth   = 7
	juniperDefaultASListWidth  = 8
)

func juniperSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorJuniper,
		DisplayName: "Juniper JunOS",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenRouteFilterList,
			GenASPath,
			GenOASPath,
			GenASSet,
			GenASList,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, juniperDefaultASPathWidth},
			widthDefault{GenOASPath, juniperDefaultOASPathWidth},
			widthDefault{GenASSet, juniperDefaultASSetWidth},
			widthDefault{GenASList, juniperDefaultASListWidth},
		),
		SupportsMixedAF:     true,
		SupportsAggregation: generationFlags(GenEACL, GenRouteFilterList),
		SupportsRefine:      generationFlags(GenEACL, GenRouteFilterList),
		SupportsMatch:       true,
		SupportsZeroASPath:  true,
		SupportsIPv6EACL:    true,
		Formatter:           Func(formatJuniper),
	}
}

func formatJuniper(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeJuniperPrefixList(ew, res, &o)

	case GenEACL:
		writeJuniperRouteFilter(ew, res, &o)

	case GenRouteFilterList:
		writeJuniperRouteFilterList(ew, res, &o)

	case GenASPath:
		writeJuniperASPath(ew, res, &o)

	case GenOASPath:
		writeJuniperOASPath(ew, res, &o)

	case GenASSet:
		writeJuniperASList(ew, res, &o)

	case GenASList:
		writeJuniperOriginASList(ew, res, &o)

	default:
		return fmt.Errorf("%w: Juniper does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func juniperReplaceTag(o *Options) string {
	if o.NoDelete {
		return ""
	}

	return "replace:\n"
}

func writeJuniperPrefixList(ew *writeState, res *Result, o *Options) {

	ew.printf("policy-options {\n%s prefix-list %s {\n", juniperReplaceTag(o), o.Name)

	writeTree := func(tree *radix.Tree) {
		if tree == nil {
			return
		}

		for e := range tree.Entries() {
			ew.printf("    %s;\n", e.Prefix)
		}
	}

	if o.MixedAF {
		writeTree(res.V4)
		writeTree(res.V6)
	} else {
		writeTree(res.primaryTree(o.IPv6))
	}

	ew.writeString(" }\n}\n")
}

func writeJuniperRouteFilter(ew *writeState, res *Result, o *Options) {

	pol, term, hasSlash := strings.Cut(o.Name, "/")
	if hasSlash {
		ew.printf("policy-options {\n policy-statement %s {\n  term %s {\n%s   from {\n", pol, term, juniperReplaceTag(o))
	} else {
		ew.printf("policy-options {\n policy-statement %s { \n%s  from {\n", o.Name, juniperReplaceTag(o))
	}

	if o.Match != "" {
		ew.printf("    %s;\n", o.Match)
	}

	if res.isPrefixEmpty(o) {
		writeJuniperEmptyReject(ew, o, "route-filter ")
	} else {
		writeJuniperFilterTrees(ew, res, o, "route-filter ")
	}

	if hasSlash {
		ew.writeString("   }\n  }\n }\n}\n")
	} else {
		ew.writeString("  }\n }\n}\n")
	}
}

func writeJuniperRouteFilterList(ew *writeState, res *Result, o *Options) {

	ew.printf("policy-options {\n%s  route-filter-list %s {\n", juniperReplaceTag(o), o.Name)

	if res.isPrefixEmpty(o) {
		writeJuniperEmptyReject(ew, o, "")
	} else {
		writeJuniperFilterTrees(ew, res, o, "")
	}

	ew.writeString("  }\n}\n")
}

func writeJuniperEmptyReject(ew *writeState, o *Options, prefix string) {

	if o.MixedAF {
		ew.printf("    %s0.0.0.0/0 orlonger reject;\n", prefix)
		ew.printf("    %s::/0 orlonger reject;\n", prefix)
		return
	}

	if o.IPv6 {
		ew.printf("    %s::/0 orlonger reject;\n", prefix)
		return
	}

	ew.printf("    %s0.0.0.0/0 orlonger reject;\n", prefix)
}

func writeJuniperFilterTrees(ew *writeState, res *Result, o *Options, itemPrefix string) {

	writeTree := func(tree *radix.Tree) {
		if tree == nil {
			return
		}

		for e := range tree.Entries() {
			writeJuniperFilterEntry(ew, itemPrefix, e)
		}
	}

	if o.MixedAF {
		writeTree(res.V4)
		writeTree(res.V6)
	} else {
		writeTree(res.primaryTree(o.IPv6))
	}
}

func writeJuniperFilterEntry(ew *writeState, itemPrefix string, e radix.Entry) {

	if !e.IsAggregate {
		ew.printf("    %s%s exact;\n", itemPrefix, e.Prefix)
		return
	}

	if int(e.AggregateLow) > e.Prefix.Bits() {
		ew.printf("    %s%s prefix-length-range /%d-/%d;\n",
			itemPrefix, e.Prefix, e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("    %s%s upto /%d;\n", itemPrefix, e.Prefix, e.AggregateHi)
}

func writeJuniperASPath(ew *writeState, res *Result, o *Options) {

	ew.printf("policy-options {\n%s as-path-group %s {\n", juniperReplaceTag(o), o.Name)

	width := effectiveASWidth(o, juniperDefaultASPathWidth)
	lineNo := 0

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("  as-path a%d \"^%d(%d)*$\";\n", lineNo, o.ASNumber, o.ASNumber)
		lineNo++
	}

	regexPrefix := "^.*("
	if o.ASNumber != 0 {
		regexPrefix = fmt.Sprintf("^%d(.)*(", o.ASNumber)
	}

	nc := 0
	for a := range res.ASNs.All() {
		if o.ASNumber != 0 && a == o.ASNumber {
			continue
		}

		writeJuniperASPathToken(ew, regexPrefix, uint64(a), &nc, &lineNo, width)
	}

	finishJuniperASPath(ew, nc, lineNo)
}

func writeJuniperOASPath(ew *writeState, res *Result, o *Options) {

	ew.printf("policy-options {\n%s as-path-group %s {\n", juniperReplaceTag(o), o.Name)

	width := effectiveASWidth(o, juniperDefaultOASPathWidth)
	lineNo := 0

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("  as-path a%d \"^%d(%d)*$\";\n", lineNo, o.ASNumber, o.ASNumber)
		lineNo++
	}

	nc := 0
	for a := range res.ASNs.All() {
		if a == o.ASNumber {
			continue
		}

		writeJuniperASPathToken(ew, "^(.)*(", uint64(a), &nc, &lineNo, width)
	}

	finishJuniperASPath(ew, nc, lineNo)
}

func writeJuniperASPathToken(ew *writeState, regexPrefix string, a uint64, nc, lineNo *int, width int) {

	if *nc == 0 {
		ew.printf("  as-path a%d \"%s%d", *lineNo, regexPrefix, a)
	} else {
		ew.writeByte('|')
		ew.writeUint(a)
	}

	*nc++
	if width > 0 && *nc == width {
		ew.writeString(")$\";\n")
		*nc = 0
		*lineNo++
	}
}

func finishJuniperASPath(ew *writeState, nc, lineNo int) {

	if nc > 0 {
		ew.writeString(")$\";\n")
	} else if lineNo == 0 {
		ew.writeString("  as-path aNone \"!.*\";\n")
	}

	ew.writeString(" }\n}\n")
}

func writeJuniperASList(ew *writeState, res *Result, o *Options) {

	ew.printf("policy-options {\n%s as-list-group %s {\n", juniperReplaceTag(o), o.Name)

	width := effectiveASWidth(o, juniperDefaultASSetWidth)
	nc, lineNo := 0, 0
	var first, last asn.ASN

	for a := range res.ASNs.All() {
		if last != 0 && a == last+1 {
			last = a
			continue
		}

		if last != 0 && last != first {
			ew.writeByte('-')
			ew.writeUint(uint64(last))
			nc++
			if width > 0 && nc == width {
				ew.writeString(" ];\n")
				nc = 0
				lineNo++
			}
		}

		if nc == 0 {
			ew.printf("  as-list a%04d members [ ", lineNo)
			ew.writeUint(uint64(a))
		} else {
			ew.writeByte(' ')
			ew.writeUint(uint64(a))
		}

		first, last = a, a
		nc++
		if width > 0 && nc == width {
			ew.writeString(" ];\n")
			nc = 0
			first, last = 0, 0
			lineNo++
		}
	}

	if last != 0 && last != first {
		ew.writeByte('-')
		ew.writeUint(uint64(last))
	}

	finishJuniperASList(ew, nc, lineNo, o.ASNumber)
}

func finishJuniperASList(ew *writeState, nc, lineNo int, replacement asn.ASN) {

	if nc > 0 {
		ew.writeString(" ];\n")
	} else if lineNo == 0 {
		if replacement == 0 {
			ew.writeString("  /* generated as-list is empty, use -a NNN to set replacement asn */\n")
		} else {
			ew.printf("  /* generated as-list is empty, using replacement from -a %d */\n", replacement)
			ew.printf("  as-list aNone members %d;\n", replacement)
		}
	}

	ew.writeString(" }\n}\n")
}

func writeJuniperOriginASList(ew *writeState, res *Result, o *Options) {

	ew.printf("policy-options {\n%s as-list-group %s {\n", juniperReplaceTag(o), o.Name)

	width := effectiveASWidth(o, juniperDefaultASListWidth)
	lineNo := 0

	if o.ASNumber != 0 && res.ASNs.Contains(o.ASNumber) {
		ew.printf("  as-list a0 members %d;\n", o.ASNumber)
		lineNo++
	}

	nc := 0
	for a := range res.ASNs.All() {
		if a == o.ASNumber {
			continue
		}

		if nc == 0 {
			ew.printf("  as-list a%d members [", lineNo)
		}

		if a != 0 {
			ew.printf(" %d", a)
		}

		nc++
		if width > 0 && nc == width {
			ew.writeString(" ];\n")
			nc = 0
			lineNo++
		}
	}

	if nc > 0 {
		ew.writeString(" ];\n")
	}

	ew.writeString(" }\n}\n")
}
