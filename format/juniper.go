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

func formatJuniper(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

	if err := ctx.Err(); err != nil {
		return err
	}

	if res == nil {
		return ErrNilResult
	}

	options, err := normalizeOptions(opts)
	if err != nil {
		return err
	}

	writeBuf := newWriteState(writer)

	switch options.Generation {
	case GenPrefixList:
		writeJuniperPrefixList(writeBuf, res, &options)

	case GenEACL:
		writeJuniperRouteFilter(writeBuf, res, &options)

	case GenRouteFilterList:
		writeJuniperRouteFilterList(writeBuf, res, &options)

	case GenASPath:
		writeJuniperASPath(writeBuf, res, &options)

	case GenOASPath:
		writeJuniperOASPath(writeBuf, res, &options)

	case GenASSet:
		writeJuniperASList(writeBuf, res, &options)

	case GenASList:
		writeJuniperOriginASList(writeBuf, res, &options)

	default:
		return fmt.Errorf("%w: Juniper does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func juniperReplaceTag(o *Options) string {

	if o.NoDelete {
		return ""
	}

	return "replace:\n"
}

func writeJuniperPrefixList(writer *writeState, res *Result, options *Options) {

	writer.printf("policy-options {\n%s prefix-list %s {\n", juniperReplaceTag(options), options.Name)

	writeTree := func(tree *radix.Tree) {

		if tree == nil {
			return
		}

		for e := range tree.Entries() {
			writer.printf("    %s;\n", e.Prefix)
		}
	}

	if options.MixedAF {
		writeTree(res.V4)
		writeTree(res.V6)
	} else {
		writeTree(res.primaryTree(options.IPv6))
	}

	writer.writeString(" }\n}\n")
}

func writeJuniperRouteFilter(writer *writeState, res *Result, options *Options) {

	pol, term, hasSlash := strings.Cut(options.Name, "/")
	if hasSlash {
		writer.printf(
			"policy-options {\n policy-statement %s {\n  term %s {\n%s   from {\n",
			pol, term, juniperReplaceTag(options),
		)
	} else {
		writer.printf("policy-options {\n policy-statement %s { \n%s  from {\n", options.Name, juniperReplaceTag(options))
	}

	if options.Match != "" {
		writer.printf("    %s;\n", options.Match)
	}

	if res.isPrefixEmpty(options) {
		writeJuniperEmptyReject(writer, options, "route-filter ")
	} else {
		writeJuniperFilterTrees(writer, res, options, "route-filter ")
	}

	if hasSlash {
		writer.writeString("   }\n  }\n }\n}\n")
	} else {
		writer.writeString("  }\n }\n}\n")
	}
}

func writeJuniperRouteFilterList(writer *writeState, res *Result, options *Options) {

	writer.printf("policy-options {\n%s  route-filter-list %s {\n", juniperReplaceTag(options), options.Name)

	if res.isPrefixEmpty(options) {
		writeJuniperEmptyReject(writer, options, "")
	} else {
		writeJuniperFilterTrees(writer, res, options, "")
	}

	writer.writeString("  }\n}\n")
}

func writeJuniperEmptyReject(writer *writeState, options *Options, prefix string) {

	if options.MixedAF {
		writer.printf("    %s0.0.0.0/0 orlonger reject;\n", prefix)
		writer.printf("    %s::/0 orlonger reject;\n", prefix)
		return
	}

	if options.IPv6 {
		writer.printf("    %s::/0 orlonger reject;\n", prefix)
		return
	}

	writer.printf("    %s0.0.0.0/0 orlonger reject;\n", prefix)
}

func writeJuniperFilterTrees(writer *writeState, res *Result, options *Options, itemPrefix string) {

	writeTree := func(tree *radix.Tree) {

		if tree == nil {
			return
		}

		for e := range tree.Entries() {
			writeJuniperFilterEntry(writer, itemPrefix, e)
		}
	}

	if options.MixedAF {
		writeTree(res.V4)
		writeTree(res.V6)
	} else {
		writeTree(res.primaryTree(options.IPv6))
	}
}

func writeJuniperFilterEntry(writer *writeState, itemPrefix string, entry radix.Entry) {

	if !entry.IsAggregate {
		writer.printf("    %s%s exact;\n", itemPrefix, entry.Prefix)
		return
	}

	if int(entry.AggregateLow) > entry.Prefix.Bits() {
		writer.printf("    %s%s prefix-length-range /%d-/%d;\n",
			itemPrefix, entry.Prefix, entry.AggregateLow, entry.AggregateHi)
		return
	}

	writer.printf("    %s%s upto /%d;\n", itemPrefix, entry.Prefix, entry.AggregateHi)
}

func writeJuniperASPath(writer *writeState, res *Result, options *Options) {

	writer.printf("policy-options {\n%s as-path-group %s {\n", juniperReplaceTag(options), options.Name)

	width := effectiveASWidth(options, juniperDefaultASPathWidth)
	lineNo := 0

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("  as-path a%d \"^%d(%d)*$\";\n", lineNo, options.ASNumber, options.ASNumber)
		lineNo++
	}

	regexPrefix := "^.*("
	if options.ASNumber != 0 {
		regexPrefix = fmt.Sprintf("^%d(.)*(", options.ASNumber)
	}

	lineCount := 0
	for a := range res.ASNs.All() {
		if options.ASNumber != 0 && a == options.ASNumber {
			continue
		}

		writeJuniperASPathToken(writer, regexPrefix, uint64(a), &lineCount, &lineNo, width)
	}

	finishJuniperASPath(writer, lineCount, lineNo)
}

func writeJuniperOASPath(writer *writeState, res *Result, options *Options) {

	writer.printf("policy-options {\n%s as-path-group %s {\n", juniperReplaceTag(options), options.Name)

	width := effectiveASWidth(options, juniperDefaultOASPathWidth)
	lineNo := 0

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("  as-path a%d \"^%d(%d)*$\";\n", lineNo, options.ASNumber, options.ASNumber)
		lineNo++
	}

	lineCount := 0
	for a := range res.ASNs.All() {
		if a == options.ASNumber {
			continue
		}

		writeJuniperASPathToken(writer, "^(.)*(", uint64(a), &lineCount, &lineNo, width)
	}

	finishJuniperASPath(writer, lineCount, lineNo)
}

func writeJuniperASPathToken(
	writer *writeState,
	regexPrefix string,
	asnNumber uint64,
	lineCount, lineNo *int,
	width int,
) {

	if *lineCount == 0 {
		writer.printf("  as-path a%d \"%s%d", *lineNo, regexPrefix, asnNumber)
	} else {
		writer.writeByte('|')
		writer.writeUint(asnNumber)
	}

	*lineCount++
	if width > 0 && *lineCount == width {
		writer.writeString(")$\";\n")
		*lineCount = 0
		*lineNo++
	}
}

func finishJuniperASPath(writer *writeState, nc, lineNo int) {

	if nc > 0 {
		writer.writeString(")$\";\n")
	} else if lineNo == 0 {
		writer.writeString("  as-path aNone \"!.*\";\n")
	}

	writer.writeString(" }\n}\n")
}

func writeJuniperASList(writer *writeState, res *Result, options *Options) {

	writer.printf("policy-options {\n%s as-list-group %s {\n", juniperReplaceTag(options), options.Name)

	width := effectiveASWidth(options, juniperDefaultASSetWidth)
	lineCount, lineNo := 0, 0
	var first, last asn.ASN

	for left := range res.ASNs.All() {
		if last != 0 && left == last+1 {
			last = left
			continue
		}

		if last != 0 && last != first {
			writer.writeByte('-')
			writer.writeUint(uint64(last))
			lineCount++
			if width > 0 && lineCount == width {
				writer.writeString(" ];\n")
				lineCount = 0
				lineNo++
			}
		}

		if lineCount == 0 {
			writer.printf("  as-list a%04d members [ ", lineNo)
			writer.writeUint(uint64(left))
		} else {
			writer.writeByte(' ')
			writer.writeUint(uint64(left))
		}

		first, last = left, left
		lineCount++
		if width > 0 && lineCount == width {
			writer.writeString(" ];\n")
			lineCount = 0
			first, last = 0, 0
			lineNo++
		}
	}

	if last != 0 && last != first {
		writer.writeByte('-')
		writer.writeUint(uint64(last))
	}

	finishJuniperASList(writer, lineCount, lineNo, options.ASNumber)
}

func finishJuniperASList(writer *writeState, nc, lineNo int, replacement asn.ASN) {

	if nc > 0 {
		writer.writeString(" ];\n")
	} else if lineNo == 0 {
		if replacement == 0 {
			writer.writeString("  /* generated as-list is empty, use -a NNN to set replacement asn */\n")
		} else {
			writer.printf("  /* generated as-list is empty, using replacement from -a %d */\n", replacement)
			writer.printf("  as-list aNone members %d;\n", replacement)
		}
	}

	writer.writeString(" }\n}\n")
}

func writeJuniperOriginASList(writer *writeState, res *Result, options *Options) {

	writer.printf("policy-options {\n%s as-list-group %s {\n", juniperReplaceTag(options), options.Name)

	width := effectiveASWidth(options, juniperDefaultASListWidth)
	lineNo := 0

	if options.ASNumber != 0 && res.ASNs.Contains(options.ASNumber) {
		writer.printf("  as-list a0 members %d;\n", options.ASNumber)
		lineNo++
	}

	lineCount := 0
	for first := range res.ASNs.All() {
		if first == options.ASNumber {
			continue
		}

		if lineCount == 0 {
			writer.printf("  as-list a%d members [", lineNo)
		}

		if first != 0 {
			writer.printf(" %d", first)
		}

		lineCount++
		if width > 0 && lineCount == width {
			writer.writeString(" ];\n")
			lineCount = 0
			lineNo++
		}
	}

	if lineCount > 0 {
		writer.writeString(" ];\n")
	}

	writer.writeString(" }\n}\n")
}
