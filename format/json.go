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

func formatJSON(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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
		writeJSONPrefixList(ew, res, &o)

	case GenASPath, GenASSet:
		writeJSONASList(ew, res, &o)

	case GenEACL, GenRouteFilterList, GenOASPath, GenASList:
		return fmt.Errorf("%w: JSON does not support %q", ErrUnsupportedGeneration, o.Generation)

	default:
		return fmt.Errorf("%w: JSON does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	return ew.flush()
}

func writeJSONPrefixList(ew *writeState, res *Result, o *Options) {

	ew.printf("{ %s: [", jsonStringLiteral(o.Name))

	needsComma := false
	writeTree := func(tree *radix.Tree) {
		if tree == nil {
			return
		}

		for e := range tree.Entries() {
			writeJSONPrefixEntry(ew, e, needsComma, o.EscapeJSONSlash)
			needsComma = true
		}
	}

	if o.MixedAF {
		writeTree(res.V4)
		writeTree(res.V6)
	} else {
		writeTree(res.primaryTree(o.IPv6))
	}

	ew.writeString("\n] }\n")
}

func writeJSONPrefixEntry(ew *writeState, e radix.Entry, needsComma, escapeSlash bool) {

	prefix := e.Prefix.String()
	if escapeSlash {
		prefix = strings.Replace(prefix, "/", `\/`, 1)
	}

	comma := ""
	if needsComma {
		comma = ","
	}

	if !e.IsAggregate {
		ew.printf("%s\n    { \"prefix\": \"%s\", \"exact\": true }", comma, prefix)
		return
	}

	if int(e.AggregateLow) > e.Prefix.Bits() {
		ew.printf("%s\n    { \"prefix\": \"%s\", \"exact\": false,\n      \"greater-equal\": %d, \"less-equal\": %d }",
			comma, prefix, e.AggregateLow, e.AggregateHi)
		return
	}

	ew.printf("%s\n    { \"prefix\": \"%s\", \"exact\": false, \"less-equal\": %d }",
		comma, prefix, e.AggregateHi)
}

func writeJSONASList(ew *writeState, res *Result, o *Options) {

	ew.printf("{%s: [", jsonStringLiteral(o.Name))

	defWidth := jsonDefaultASPathWidth
	if o.Generation == GenASSet {
		defWidth = jsonDefaultASSetWidth
	}

	width := effectiveASWidth(o, defWidth)
	needsComma := false
	nc := 0

	if res.ASNs != nil {
		for a := range res.ASNs.All() {
			comma := ""
			if needsComma {
				comma = ","
			}

			if nc == 0 {
				ew.printf("%s\n  %d", comma, a)
			} else {
				ew.printf("%s%d", comma, a)
			}

			needsComma = true
			nc++
			if width > 0 && nc == width {
				nc = 0
			}
		}
	}

	ew.writeString("\n]}\n")
}

func jsonStringLiteral(s string) string {

	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}

	return string(b)
}
