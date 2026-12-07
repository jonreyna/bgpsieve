package main

import (
	"errors"
	"strings"
)

var (
	errNativeNokiaSRL = errors.New("-n followed by -2 means Nokia SR OS MD-CLI and allow AS23456 in native mode, " +
		"not bgpq4's -n2 (Nokia SR Linux): " +
		"use --vendor nokia-srl, or put -2 before -n")
	errNativeHyperASN = errors.New("-H takes no value in native mode, where it means hyper-aggregation: " +
		"use --compat bgpq4 for bgpq4's -H <asn> origin as-list")
)

// nativeAmbiguity tracks native-mode short flags that read the same as a
// bgpq4 flag but mean something else, so a bgpq4 command line fails instead
// of quietly producing a different filter.
type nativeAmbiguity struct {
	// sawN is set once -n (Nokia SR OS MD-CLI) has been seen.
	sawN bool
	// nThen2 is set when -2 follows -n, as in bgpq4's -n2.
	nThen2 bool
	// lastShort is the last short flag seen.
	lastShort string
}

// see records one parsed short flag, in command-line order.
func (ambiguity *nativeAmbiguity) see(short string) {

	switch short {
	case "n":
		ambiguity.sawN = true

	case "2":
		ambiguity.nThen2 = ambiguity.nThen2 || ambiguity.sawN
	}

	ambiguity.lastShort = short
}

// check reports a bgpq4-style -n2, or -H followed by a bare number. Parsing
// stops at the first object, so after -H that number is the first object.
func (ambiguity *nativeAmbiguity) check(objects []string) error {

	if ambiguity.nThen2 {
		return errNativeNokiaSRL
	}

	if ambiguity.lastShort == "H" && len(objects) > 0 && isDecimal(objects[0]) {
		return errNativeHyperASN
	}

	return nil
}

func isDecimal(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
