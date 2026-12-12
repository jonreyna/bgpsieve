package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pborman/getopt/v2"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
)

var (
	errShowHelp            = errors.New("show help")
	errShowVersion         = errors.New("show version")
	errInvalidFlag         = errors.New("invalid flag")
	errInvalidPreviousFile = errors.New("invalid previous file")
	errInvalidVRPSource    = errors.New("invalid vrp source")
	errUnexpectedStatus    = errors.New("unexpected status")
)

type cliConfig struct {
	compat       bgpsieve.Compat
	request      bgpsieve.Request
	localAddr    string
	debugLevel   int
	templateDir  string
	timeout      time.Duration
	previousFile string
	rpki         rpkiCLIConfig
}

func registerLongFlags(set *getopt.Set, compat bgpsieve.Compat) *longFlags {

	_ = set.StringLong("compat", 0, string(compat), "compatibility mode: native, bgpq3, or bgpq4")
	return &longFlags{
		hyper:         set.BoolLong("hyper", 0, "hyper-aggregation (supernets only)"),
		showHelp:      set.BoolLong("help", 0, "show usage and exit"),
		showVersion:   set.BoolLong("version", 0, "show version and exit"),
		stripBogons:   set.BoolLong("strip-bogons", 0, "strip bogon/martian prefixes"),
		maxPrefixes:   set.IntLong("max-prefixes", 0, 0, "fail if final prefix count exceeds limit"),
		maxASNs:       set.IntLong("max-asns", 0, 0, "fail if expanded ASN count exceeds limit"),
		failOnMissing: set.BoolLong("fail-on-missing", 0, "fail if an IRR object is missing or expands empty"),
		noDelete:      set.BoolLong("no-delete", 0, "omit leading deletion or replace statement"),
		timeoutRaw:    set.StringLong("timeout", 0, "", "overall command deadline (for example, 30s)"),
		previousFile:  set.StringLong("previous", 0, "", "compare output with previous file and exit 3 if changed"),
		templateDir:   set.StringLong("template-dir", 0, "", "directory of startup *.tmpl vendor plugins"),
		vendor:        set.StringLong("vendor", 0, "", "vendor name (for example, arista or template:custom)"),
		rpkiVRPs: set.StringLong(
			"rpki-vrps", 0, "", "path or URL to validator VRP JSON (rpki-client, Routinator, RIPE)",
		),
		rpkiSLURM: set.StringLong("rpki-slurm", 0, "", "path to RFC 8416 SLURM JSON file"),
		rpkiIRRSource: set.BoolLong(
			"rpki-irr-source", 0, "load covering RPKI pseudo-objects (including max-length) from IRRd source RPKI",
		),
		rpkiMaxAgeRaw: set.StringLong("rpki-max-age", 0, "", "maximum allowed age of VRP dataset (default 24h)"),
		rpkiMaxBytes: set.StringLong(
			"rpki-max-bytes", 0, "", "maximum size in bytes of the VRP and SLURM inputs (default 134217728)",
		),
		rpkiDropInv: set.BoolLong("rpki-drop-invalid", 0, "prune RPKI-Invalid prefixes before refinement and aggregation"),
		unknownOrigin: set.StringLong(
			"unknown-origin", 0, "", "policy for origin-unknown prefixes during RPKI pruning: keep, drop, or lookup",
		),
	}
}

func resolveCommonTail(
	set *getopt.Set,
	longFlag *longFlags,
	matchRaw, sourcesRaw, serverHost string,
	getenv func(string) string,
) (parsedCommonTail, error) {

	match, err := resolveMatchFlag(set, matchRaw)
	if err != nil {
		return parsedCommonTail{}, err
	}

	sources, err := resolveSources(set, sourcesRaw, getenv)
	if err != nil {
		return parsedCommonTail{}, err
	}

	timeout, err := parseTimeoutFlag(*longFlag.timeoutRaw)
	if err != nil {
		return parsedCommonTail{}, err
	}

	rpkiCfg, err := parseRPKIFlags(longFlag)
	if err != nil {
		return parsedCommonTail{}, err
	}

	if rpkiCfg.useIRRSource && (set.IsSet('r') || set.IsSet('R')) {
		return parsedCommonTail{}, fmt.Errorf(
			"%w: --rpki-irr-source lacks descendant records, use --rpki-vrps with a full export for -r or -R", errInvalidFlag,
		)
	}

	objects, stoplist := splitObjectsAndExcept(set.Args())
	if len(objects) == 0 {
		return parsedCommonTail{}, fmt.Errorf("%w: at least one IRR object or prefix is required", errInvalidFlag)
	}

	addr, err := irrd.NormalizeAddr(serverHost)
	if err != nil {
		return parsedCommonTail{}, fmt.Errorf("invalid server address %q: %w", serverHost, err)
	}

	return parsedCommonTail{
		match:    match,
		sources:  sources,
		timeout:  timeout,
		objects:  objects,
		stoplist: stoplist,
		addr:     addr,
		rpki:     rpkiCfg,
	}, nil
}

func parseRPKIFlags(longFlag *longFlags) (rpkiCLIConfig, error) {

	record := rpkiCLIConfig{
		vrpsSource:   strings.TrimSpace(*longFlag.rpkiVRPs),
		slurmPath:    strings.TrimSpace(*longFlag.rpkiSLURM),
		useIRRSource: *longFlag.rpkiIRRSource,
		dropInvalid:  *longFlag.rpkiDropInv,
	}

	rawAge := strings.TrimSpace(*longFlag.rpkiMaxAgeRaw)
	rawBytes := strings.TrimSpace(*longFlag.rpkiMaxBytes)
	rawPolicy := strings.TrimSpace(*longFlag.unknownOrigin)
	if err := checkRPKIFlagsNeedDropInvalid(&record, rawAge, rawBytes, rawPolicy); err != nil {
		return rpkiCLIConfig{}, err
	}

	if record.vrpsSource != "" && record.useIRRSource {
		return rpkiCLIConfig{}, fmt.Errorf("%w: --rpki-vrps and --rpki-irr-source are mutually exclusive", errInvalidFlag)
	}

	if record.dropInvalid && record.vrpsSource == "" && !record.useIRRSource {
		return rpkiCLIConfig{}, fmt.Errorf(
			"%w: --rpki-drop-invalid requires --rpki-vrps or --rpki-irr-source", errInvalidFlag,
		)
	}

	if rawAge != "" {
		if record.useIRRSource {
			return rpkiCLIConfig{}, fmt.Errorf(
				"%w: --rpki-max-age can't check --rpki-irr-source, whose pseudo-objects carry no timestamp",
				errInvalidFlag,
			)
		}

		dur, err := time.ParseDuration(rawAge)
		if err != nil || dur <= 0 {
			return rpkiCLIConfig{}, fmt.Errorf(
				"%w: invalid --rpki-max-age duration %q (expected positive Go duration like 24h)",
				errInvalidFlag, rawAge,
			)
		}

		record.maxAge = dur
	}

	if rawBytes != "" {
		if record.vrpsSource == "" && record.slurmPath == "" {
			return rpkiCLIConfig{}, fmt.Errorf(
				"%w: --rpki-max-bytes limits only the --rpki-vrps and --rpki-slurm inputs", errInvalidFlag,
			)
		}

		maxBytes, err := strconv.ParseInt(rawBytes, 10, 64)
		if err != nil || maxBytes <= 0 {
			return rpkiCLIConfig{}, fmt.Errorf(
				"%w: invalid --rpki-max-bytes %q (expected a positive number of bytes)",
				errInvalidFlag, rawBytes,
			)
		}

		record.maxBytes = maxBytes
	}

	record.unknownPolicy = bgpsieve.UnknownOriginPolicy(strings.ToLower(rawPolicy))
	if !record.unknownPolicy.IsValid() {
		return rpkiCLIConfig{}, fmt.Errorf(
			"%w: invalid --unknown-origin policy %q (expected keep, drop, or lookup)",
			errInvalidFlag, *longFlag.unknownOrigin,
		)
	}

	return record, nil
}

// checkRPKIFlagsNeedDropInvalid rejects RPKI flags given without
// --rpki-drop-invalid, which would otherwise do nothing and leave the user
// believing the output was validated.
func checkRPKIFlagsNeedDropInvalid(record *rpkiCLIConfig, rawAge, rawBytes, rawPolicy string) error {

	if record.dropInvalid {
		return nil
	}

	for _, file := range []struct {
		name string
		set  bool
	}{
		{"--rpki-vrps", record.vrpsSource != ""},
		{"--rpki-irr-source", record.useIRRSource},
		{"--rpki-slurm", record.slurmPath != ""},
		{"--rpki-max-age", rawAge != ""},
		{"--rpki-max-bytes", rawBytes != ""},
		{"--unknown-origin", rawPolicy != ""},
	} {
		if file.set {
			return fmt.Errorf("%w: %s has no effect without --rpki-drop-invalid", errInvalidFlag, file.name)
		}
	}

	return nil
}

func parseTimeoutFlag(raw string) (time.Duration, error) {

	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}

	dur, err := time.ParseDuration(raw)
	if err != nil || dur <= 0 {
		return 0, fmt.Errorf(
			"%w: invalid --timeout duration %q (expected positive Go duration like 30s)", errInvalidFlag, raw,
		)
	}

	return dur, nil
}

func parseCLIArgs(args []string, getenv func(string) string) (*cliConfig, error) {

	if len(args) == 0 {
		args = []string{"bgpsieve"}
	}

	compat, err := resolvePersonality(args, getenv)
	if err != nil {
		return nil, err
	}

	if compat == bgpsieve.CompatBgpq4 {
		return parseBgpq4Args(args, getenv)
	}

	return parseStandardArgs(args, getenv, compat)
}

func parseStandardArgs(args []string, getenv func(string) string, compat bgpsieve.Compat) (*cliConfig, error) {

	set := getopt.New()
	set.SetUsage(func() {})

	flags := registerStandardFlags(set, compat)

	var (
		asnFlags  []asnFlagEntry
		ambiguity nativeAmbiguity
	)

	err := set.Getopt(args, func(opt getopt.Option) bool {

		short := opt.ShortName()
		switch short {
		case "a", "f", "G":
			asnFlags = append(asnFlags, asnFlagEntry{
				flag:  short,
				value: opt.String(),
			})
		}

		if compat == bgpsieve.CompatNative {
			ambiguity.see(short)
		}

		return true
	})

	if err != nil {
		return nil, fmt.Errorf("parse flags: %w", err)
	}

	if compat == bgpsieve.CompatNative {
		if ambErr := ambiguity.check(set.Args()); ambErr != nil {
			return nil, ambErr
		}
	}

	if *flags.longFlag.showHelp {
		return nil, errShowHelp
	}

	if *flags.longFlag.showVersion {
		return nil, errShowVersion
	}

	return buildStandardCLIConfig(set, flags, asnFlags, compat, getenv)
}

func buildStandardCLIConfig(
	set *getopt.Set,
	flags *standardFlags,
	asnFlags []asnFlagEntry,
	compat bgpsieve.Compat,
	getenv func(string) string,
) (*cliConfig, error) {

	vendor, err := resolveVendorFlag(set, vendorSelections{
		vendorLong: *flags.longFlag.vendor,
		bird:       *flags.vendorBIRD,
		openbgpd:   *flags.vendorOBGP,
		juniper:    *flags.vendorJun,
		json:       *flags.vendorJSON,
		nokia:      *flags.vendorNokia,
		nokiaMD:    *flags.vendorNokiaM,
		huawei:     *flags.vendorHuawei,
		huaweiXPL:  *flags.vendorHXPL,
		ciscoXR:    *flags.vendorXR,
		arista:     *flags.vendorArista,
		mikrotik6:  *flags.vendorMK6,
	})
	if err != nil {
		return nil, err
	}

	gen, err := resolveGenerationFlag(set, *flags.genPrefix, *flags.genEACL, *flags.genASSet, *flags.genRFList, false)
	if err != nil {
		return nil, err
	}

	family, err := resolveAddressFamilyFlag(*flags.af4, *flags.af6, *flags.afMixed)
	if err != nil {
		return nil, err
	}

	asNum, err := resolveASNumberFlags(asnFlags, true)
	if err != nil {
		return nil, err
	}

	tail, err := resolveCommonTail(set, flags.longFlag, *flags.matchRaw, *flags.sourcesRaw, *flags.serverHost, getenv)
	if err != nil {
		return nil, err
	}

	cfg := assembleStandardCLIConfig(set, flags, compat, vendor, gen, family, asNum, &tail)
	if err := applyNumericFlags(
		&cfg.request,
		set,
		*flags.maxDepthStr,
		*flags.maxLenStr,
		*flags.refineLowStr,
		*flags.refineHiStr,
		*flags.asWidthStr,
	); err != nil {
		return nil, err
	}

	return cfg, nil
}

func assembleStandardCLIConfig(
	set *getopt.Set,
	flags *standardFlags,
	compat bgpsieve.Compat,
	vendor bgpsieve.Vendor,
	gen bgpsieve.Generation,
	family bgpsieve.AddressFamily,
	asNum asn.ASN,
	tail *parsedCommonTail,
) *cliConfig {

	return &cliConfig{
		compat:       compat,
		localAddr:    *flags.localAddr,
		debugLevel:   *flags.debugCount,
		templateDir:  *flags.longFlag.templateDir,
		timeout:      tail.timeout,
		previousFile: *flags.longFlag.previousFile,
		rpki:         tail.rpki,
		request: bgpsieve.Request{
			Compat:               compat,
			Backend:              tail.addr,
			Addr:                 tail.addr,
			Sources:              tail.sources,
			Vendor:               vendor,
			Generation:           gen,
			AddressFamily:        family,
			Name:                 *flags.name,
			Objects:              tail.objects,
			Stoplist:             tail.stoplist,
			ASNumber:             asNum,
			ASWidthSet:           set.IsSet('W'),
			ASDot:                *flags.asdot,
			Sequence:             sequenceFor(vendor, gen, *flags.sequence),
			Match:                tail.match,
			AllowMatchDelimiters: true,
			CustomFormat:         *flags.customFmt,
			Aggregate:            *flags.aggCount > 0,
			HyperAggregate:       *flags.hyperAgg || *flags.longFlag.hyper,
			StripBogons:          *flags.longFlag.stripBogons,
			ASN32:                *flags.asn32 || vendor == bgpsieve.VendorOpenBGPD,
			AllowAS23456:         *flags.allowAS23456,
			AllowSpecialASNs:     *flags.allowSpecial,
			ValidateASNs:         *flags.validateASNs,
			Sequential:           *flags.sequential,
			MaxPrefixes:          *flags.longFlag.maxPrefixes,
			MaxASNs:              *flags.longFlag.maxASNs,
			FailOnMissing:        *flags.longFlag.failOnMissing,
			NoDelete:             *flags.longFlag.noDelete,
			RPKIDropInvalid:      tail.rpki.dropInvalid,
			UnknownOriginPolicy:  tail.rpki.unknownPolicy,
			UseServerExclude:     compat == bgpsieve.CompatNative,
		},
	}
}

// sequenceFor reports whether to emit sequence numbers. Arista EOS prefix
// modes always get them, as with bgpq4's -e, but AS-path modes have none, so
// forcing them there would fail validation. An explicit -s is kept as asked.
func sequenceFor(vendor bgpsieve.Vendor, gen bgpsieve.Generation, requested bool) bool {
	return requested || (vendor == bgpsieve.VendorArista && gen.IsPrefixMode())
}

func parseBgpq4Args(args []string, getenv func(string) string) (*cliConfig, error) {

	set := getopt.New()
	set.SetUsage(func() {})

	flags := registerBgpq4Flags(set)

	var (
		vendor   bgpsieve.Vendor
		optErr   error
		asnFlags []asnFlagEntry
	)

	err := set.Getopt(args, func(opt getopt.Option) bool {

		if optErr != nil {
			return false
		}

		if err := handleBgpq4ShortOpt(opt, &vendor, &asnFlags); err != nil {
			optErr = err
			return false
		}

		return true
	})

	if optErr != nil {
		return nil, optErr
	}

	if err != nil {
		return nil, fmt.Errorf("parse flags: %w", err)
	}

	if *flags.longFlag.showHelp {
		return nil, errShowHelp
	}

	if *flags.longFlag.showVersion || *flags.showVerShort {
		return nil, errShowVersion
	}

	return buildBgpq4CLIConfig(set, flags, vendor, asnFlags, getenv)
}

func buildBgpq4CLIConfig(
	set *getopt.Set,
	flags *bgpq4Flags,
	shortVendor bgpsieve.Vendor,
	asnFlags []asnFlagEntry,
	getenv func(string) string,
) (*cliConfig, error) {

	vendor, err := finalizeBgpq4Vendor(shortVendor, *flags.longFlag.vendor)
	if err != nil {
		return nil, err
	}

	gen, err := resolveGenerationFlag(set, false, *flags.genEACL, *flags.genASSet, *flags.genRFList, set.IsSet('H'))
	if err != nil {
		return nil, err
	}

	family, err := resolveAddressFamilyFlag(*flags.af4, *flags.af6, false)
	if err != nil {
		return nil, err
	}

	asNum, err := resolveASNumberFlags(asnFlags, false)
	if err != nil {
		return nil, err
	}

	tail, err := resolveCommonTail(set, flags.longFlag, *flags.matchRaw, *flags.sourcesRaw, *flags.serverHost, getenv)
	if err != nil {
		return nil, err
	}

	cfg := assembleBgpq4CLIConfig(set, flags, vendor, gen, family, asNum, &tail)
	if err := applyNumericFlags(
		&cfg.request,
		set,
		*flags.maxDepthStr,
		*flags.maxLenStr,
		*flags.refineLowStr,
		*flags.refineHiStr,
		*flags.asWidthStr,
	); err != nil {
		return nil, err
	}

	return cfg, nil
}

func assembleBgpq4CLIConfig(
	set *getopt.Set,
	flags *bgpq4Flags,
	vendor bgpsieve.Vendor,
	gen bgpsieve.Generation,
	family bgpsieve.AddressFamily,
	asNum asn.ASN,
	tail *parsedCommonTail,
) *cliConfig {

	return &cliConfig{
		compat:       bgpsieve.CompatBgpq4,
		debugLevel:   *flags.debugCount,
		templateDir:  *flags.longFlag.templateDir,
		timeout:      tail.timeout,
		previousFile: *flags.longFlag.previousFile,
		rpki:         tail.rpki,
		request: bgpsieve.Request{
			Compat:               bgpsieve.CompatBgpq4,
			Backend:              tail.addr,
			Addr:                 tail.addr,
			Sources:              tail.sources,
			Vendor:               vendor,
			Generation:           gen,
			AddressFamily:        family,
			Name:                 *flags.name,
			Objects:              tail.objects,
			Stoplist:             tail.stoplist,
			ASNumber:             asNum,
			ASWidthSet:           set.IsSet('W'),
			Sequence:             sequenceFor(vendor, gen, *flags.sequence),
			Match:                tail.match,
			AllowMatchDelimiters: true,
			CustomFormat:         *flags.customFmt,
			Aggregate:            *flags.aggCount > 0,
			HyperAggregate:       *flags.longFlag.hyper,
			StripBogons:          *flags.longFlag.stripBogons,
			ASN32:                true,
			AllowAS23456:         *flags.allowSpecial,
			AllowSpecialASNs:     *flags.allowSpecial,
			ValidateASNs:         *flags.validateASNs,
			Sequential:           *flags.sequential,
			MaxPrefixes:          *flags.longFlag.maxPrefixes,
			MaxASNs:              *flags.longFlag.maxASNs,
			FailOnMissing:        *flags.longFlag.failOnMissing,
			NoDelete:             *flags.longFlag.noDelete,
			RPKIDropInvalid:      tail.rpki.dropInvalid,
			UnknownOriginPolicy:  tail.rpki.unknownPolicy,
			UseAQuery:            !tail.rpki.dropInvalid,
			UseServerExclude:     true,
		},
	}
}

var bgpq4VendorFlags = map[string]bgpsieve.Vendor{ //nolint:gochecknoglobals // immutable bgpq4 flag-to-vendor table
	"b": bgpsieve.VendorBIRD,
	"B": bgpsieve.VendorOpenBGPD,
	"e": bgpsieve.VendorArista,
	"F": bgpsieve.VendorFormat,
	"J": bgpsieve.VendorJuniper,
	"j": bgpsieve.VendorJSON,
	"K": bgpsieve.VendorMikroTik6,
	"N": bgpsieve.VendorNokia,
	"n": bgpsieve.VendorNokiaMD,
	"U": bgpsieve.VendorHuawei,
	"u": bgpsieve.VendorHuaweiXPL,
	"X": bgpsieve.VendorCiscoXR,
}

func handleBgpq4ShortOpt(opt getopt.Option, vendor *bgpsieve.Vendor, asnFlags *[]asnFlagEntry) error {

	short := opt.ShortName()
	if vendorFlag, ok := bgpq4VendorFlags[short]; ok {
		if *vendor != "" {
			return fmt.Errorf(
				"%w: -b, -B, -e, -F, -J, -j, -K[7], -N, -n[2], -U, -u, and -X are mutually exclusive",
				errInvalidFlag,
			)
		}

		*vendor = vendorFlag
		return nil
	}

	switch short {
	case "2":
		if *vendor != bgpsieve.VendorNokiaMD {
			return fmt.Errorf("%w: '2' can only be used after -n", errInvalidFlag)
		}

		*vendor = bgpsieve.VendorNokiaSRL

	case "7":
		if *vendor != bgpsieve.VendorMikroTik6 {
			return fmt.Errorf("%w: '7' can only be used after -K", errInvalidFlag)
		}

		*vendor = bgpsieve.VendorMikroTik7

	case "D":
		return fmt.Errorf("%w: -D is not supported in bgpq4 mode", errInvalidFlag)

	case "a", "f", "G", "H":
		*asnFlags = append(*asnFlags, asnFlagEntry{
			flag:  short,
			value: opt.String(),
		})
	}

	return nil
}

func finalizeBgpq4Vendor(shortVendor bgpsieve.Vendor, longVendor string) (bgpsieve.Vendor, error) {

	if shortVendor != "" && longVendor != "" {
		return "", fmt.Errorf("%w: short vendor flags and --vendor are mutually exclusive", errInvalidFlag)
	}

	if longVendor != "" {
		return bgpsieve.Vendor(longVendor), nil
	}

	if shortVendor == "" {
		return bgpsieve.VendorCisco, nil
	}

	return shortVendor, nil
}

func resolveVendorFlag(set *getopt.Set, sel vendorSelections) (bgpsieve.Vendor, error) {

	var chosen bgpsieve.Vendor
	count := 0
	pick := func(v bgpsieve.Vendor) {
		chosen = v
		count++
	}

	checks := []struct {
		on bool
		v  bgpsieve.Vendor
	}{
		{sel.bird, bgpsieve.VendorBIRD},
		{sel.openbgpd, bgpsieve.VendorOpenBGPD},
		{set.IsSet('F'), bgpsieve.VendorFormat},
		{sel.juniper, bgpsieve.VendorJuniper},
		{sel.json, bgpsieve.VendorJSON},
		{sel.nokia, bgpsieve.VendorNokia},
		{sel.nokiaMD, bgpsieve.VendorNokiaMD},
		{sel.huawei, bgpsieve.VendorHuawei},
		{sel.huaweiXPL, bgpsieve.VendorHuaweiXPL},
		{sel.ciscoXR, bgpsieve.VendorCiscoXR},
		{sel.arista, bgpsieve.VendorArista},
		{sel.mikrotik6, bgpsieve.VendorMikroTik6},
	}

	for _, c := range checks {
		if c.on {
			pick(c.v)
		}
	}

	if sel.vendorLong != "" {
		pick(bgpsieve.Vendor(sel.vendorLong))
	}

	if count > 1 {
		return "", fmt.Errorf(
			"%w: -b, -B, -e, -F, -J, -j, -K, -N, -n, -U, -u, -X, and --vendor are mutually exclusive",
			errInvalidFlag,
		)
	}

	if chosen == "" {
		return bgpsieve.VendorCisco, nil
	}

	return chosen, nil
}

func resolveGenerationFlag(
	set *getopt.Set,
	genPrefix, genEACL, genASSet, genRFList, genASList bool,
) (bgpsieve.Generation, error) {

	var chosen bgpsieve.Generation
	count := 0
	pick := func(g bgpsieve.Generation) {
		chosen = g
		count++
	}

	if genPrefix {
		pick(bgpsieve.GenPrefixList)
	}

	if genEACL {
		pick(bgpsieve.GenEACL)
	}

	if set.IsSet('f') {
		pick(bgpsieve.GenASPath)
	}

	if set.IsSet('G') {
		pick(bgpsieve.GenOASPath)
	}

	if genASList {
		pick(bgpsieve.GenASList)
	}

	if genASSet {
		pick(bgpsieve.GenASSet)
	}

	if genRFList {
		pick(bgpsieve.GenRouteFilterList)
	}

	if count > 1 {
		return "", fmt.Errorf("%w: -E, -f, -G, -H, -P, -t, and -z are mutually exclusive", errInvalidFlag)
	}

	if chosen == "" {
		return bgpsieve.GenPrefixList, nil
	}

	return chosen, nil
}

func resolveAddressFamilyFlag(af4, af6, afMixed bool) (bgpsieve.AddressFamily, error) {

	count := 0
	if af4 {
		count++
	}

	if af6 {
		count++
	}

	if afMixed {
		count++
	}

	if count > 1 {
		return "", fmt.Errorf("%w: -4, -6, and -x are mutually exclusive", errInvalidFlag)
	}

	if af6 {
		return bgpsieve.IPv6, nil
	}

	if afMixed {
		return bgpsieve.Mixed, nil
	}

	return bgpsieve.IPv4, nil
}

func resolveASNumberFlags(entries []asnFlagEntry, allowFZero bool) (asn.ASN, error) {

	var out asn.ASN
	for _, entry := range entries {
		allowZero := allowFZero && entry.flag == "f"
		a, err := parseFlagASN(entry.value, allowZero)
		if err != nil {
			return 0, fmt.Errorf("invalid -%s ASN %q: %w", entry.flag, entry.value, err)
		}

		out = a
	}

	return out, nil
}

func parseFlagASN(raw string, allowZero bool) (asn.ASN, error) {

	first, err := asn.Parse(raw)
	if err != nil {
		return 0, err
	}

	if !allowZero && first == 0 {
		return 0, asn.ErrInvalidASN
	}

	return first, nil
}

func resolveMatchFlag(set *getopt.Set, raw string) (string, error) {

	if !set.IsSet('M') {
		return "", nil
	}

	return format.UnescapeMatch(raw)
}

func applyNumericFlags(
	req *bgpsieve.Request,
	set *getopt.Set,
	maxDepthStr, maxLenStr, refineLowStr, refineHiStr, asWidthStr string,
) error {

	if set.IsSet('L') {
		v, err := strconv.Atoi(maxDepthStr)
		if err != nil || v < 1 {
			return fmt.Errorf("%w: invalid maximum recursion (-L): %q", errInvalidFlag, maxDepthStr)
		}

		req.MaxDepth = v
	}

	if set.IsSet('m') {
		v, err := parsePositiveUint8(maxLenStr)
		if err != nil {
			return fmt.Errorf("%w: invalid max prefix length (-m): %q", errInvalidFlag, maxLenStr)
		}

		req.MaxLen = v
	}

	if set.IsSet('r') {
		v, err := parsePositiveUint8(refineLowStr)
		if err != nil {
			return fmt.Errorf("%w: invalid refine low (-r): %q", errInvalidFlag, refineLowStr)
		}

		req.RefineLow = v
	}

	if set.IsSet('R') {
		v, err := parsePositiveUint8(refineHiStr)
		if err != nil {
			return fmt.Errorf("%w: invalid refine high (-R): %q", errInvalidFlag, refineHiStr)
		}

		req.RefineHigh = v
	}

	if set.IsSet('W') {
		v, err := strconv.Atoi(asWidthStr)
		if err != nil || v < 0 {
			return fmt.Errorf("%w: invalid AS width (-W): %q", errInvalidFlag, asWidthStr)
		}

		req.ASWidth = v
	}

	return nil
}

func parsePositiveUint8(raw string) (uint8, error) {

	v, err := strconv.ParseUint(raw, 10, 8)
	if err != nil || v == 0 {
		return 0, fmt.Errorf("%w: must be a positive integer: %q", errInvalidFlag, raw)
	}

	return uint8(v), nil
}

func resolveSources(set *getopt.Set, raw string, getenv func(string) string) ([]string, error) {

	srcStr := raw
	if !set.IsSet('S') && getenv != nil {
		srcStr = getenv("IRRD_SOURCES")
	}

	srcStr = strings.TrimSpace(srcStr)
	if srcStr == "" {
		return nil, nil
	}

	var sources []string
	for part := range strings.SplitSeq(srcStr, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			sources = append(sources, part)
		}
	}

	if _, err := irrd.CanonicalSources(sources); err != nil {
		return nil, fmt.Errorf("invalid sources %q: %w", srcStr, err)
	}

	return sources, nil
}

func splitObjectsAndExcept(args []string) ([]string, []string) {

	var objects, stoplist []string
	exceptMode := false
	for _, arg := range args {
		if !exceptMode && arg == "EXCEPT" {
			exceptMode = true
			continue
		}

		if exceptMode {
			stoplist = append(stoplist, arg)
		} else {
			objects = append(objects, arg)
		}
	}

	return objects, stoplist
}
