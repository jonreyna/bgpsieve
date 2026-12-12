package format

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/jonreyna/bgpsieve/radix"
)

const (
	jsonDefaultASPathWidth = 8
	jsonDefaultASSetWidth  = 8
)

func jsonSpec() VendorSpec {

	return VendorSpec{
		Vendor:      VendorJSON,
		DisplayName: "JSON",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenASPath,
			GenASSet,
		},
		DefaultASWidths: asWidthDefaults(
			widthDefault{GenASPath, jsonDefaultASPathWidth},
			widthDefault{GenASSet, jsonDefaultASSetWidth},
		),
		SupportsMixedAF:     true,
		SupportsAggregation: generationFlags(GenPrefixList),
		SupportsRefine:      generationFlags(GenPrefixList),
		SupportsZeroASPath:  true,
		Formatter:           Func(formatJSON),
	}
}

func formatJSON(ctx context.Context, writer io.Writer, res *Result, opts *Options) error {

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
		writeJSONPrefixList(writeBuf, res, &options)

	case GenASPath, GenASSet:
		writeJSONASList(writeBuf, res, &options)

	case GenEACL, GenRouteFilterList, GenOASPath, GenASList:
		return fmt.Errorf("%w: JSON does not support %q", ErrUnsupportedGeneration, options.Generation)

	default:
		return fmt.Errorf("%w: JSON does not support %q", ErrUnsupportedGeneration, options.Generation)
	}

	return writeBuf.flush()
}

func writeJSONPrefixList(writer *writeState, res *Result, options *Options) {

	writer.printf("{ %s: [", jsonStringLiteral(options.Name))

	needsComma := false
	writeTree := func(tree *radix.Tree) {

		if tree == nil {
			return
		}

		for e := range tree.Entries() {
			writeJSONPrefixEntry(writer, e, needsComma, options.Compat == CompatLegacy)
			needsComma = true
		}
	}

	if options.MixedAF {
		writeTree(res.V4)
		writeTree(res.V6)
	} else {
		writeTree(res.primaryTree(options.IPv6))
	}

	writer.writeString("\n] }\n")
}

func writeJSONPrefixEntry(writer *writeState, entry radix.Entry, needsComma, escapeSlash bool) {

	prefix := entry.Prefix.String()
	if escapeSlash {
		prefix = strings.Replace(prefix, "/", `\/`, 1)
	}

	comma := ""
	if needsComma {
		comma = ","
	}

	if !entry.IsAggregate {
		writer.printf("%s\n    { \"prefix\": \"%s\", \"exact\": true }", comma, prefix)
		return
	}

	if int(entry.AggregateLow) > entry.Prefix.Bits() {
		writer.printf("%s\n    { \"prefix\": \"%s\", \"exact\": false,\n      \"greater-equal\": %d, \"less-equal\": %d }",
			comma, prefix, entry.AggregateLow, entry.AggregateHi)
		return
	}

	writer.printf("%s\n    { \"prefix\": \"%s\", \"exact\": false, \"less-equal\": %d }",
		comma, prefix, entry.AggregateHi)
}

func writeJSONASList(writer *writeState, res *Result, options *Options) {

	writer.printf("{%s: [", jsonStringLiteral(options.Name))

	defWidth := jsonDefaultASPathWidth
	if options.Generation == GenASSet {
		defWidth = jsonDefaultASSetWidth
	}

	width := effectiveASWidth(options, defWidth)
	needsComma := false
	lineCount := 0

	if res.ASNs != nil {
		for first := range res.ASNs.All() {
			comma := ""
			if needsComma {
				comma = ","
			}

			if lineCount == 0 {
				writer.printf("%s\n  %d", comma, first)
			} else {
				writer.printf("%s%d", comma, first)
			}

			needsComma = true
			lineCount++
			if width > 0 && lineCount == width {
				lineCount = 0
			}
		}
	}

	writer.writeString("\n]}\n")
}

func jsonStringLiteral(s string) string {

	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}

	return string(b)
}
