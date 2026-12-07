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
	errShowHelp    = errors.New("show help")
	errShowVersion = errors.New("show version")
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

type longFlags struct {
	hyper         *bool
	showHelp      *bool
	showVersion   *bool
	stripBogons   *bool
	maxPrefixes   *int
	maxASNs       *int
	failOnMissing *bool
	noDelete      *bool
	timeoutRaw    *string
	previousFile  *string
	templateDir   *string
	vendor        *string
	rpkiVRPs      *string
	rpkiSLURM     *string
	rpkiIRRSource *bool
	rpkiMaxAgeRaw *string
	rpkiMaxBytes  *string
	rpkiDropInv   *bool
	unknownOrigin *string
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
		rpkiVRPs:      set.StringLong("rpki-vrps", 0, "", "path or URL to validator VRP JSON (rpki-client, Routinator, RIPE)"),
		rpkiSLURM:     set.StringLong("rpki-slurm", 0, "", "path to RFC 8416 SLURM JSON file"),
		rpkiIRRSource: set.BoolLong("rpki-irr-source", 0, "load covering RPKI pseudo-objects (including max-length) from IRRd source RPKI"),
		rpkiMaxAgeRaw: set.StringLong("rpki-max-age", 0, "", "maximum allowed age of VRP dataset (default 24h)"),
		rpkiMaxBytes:  set.StringLong("rpki-max-bytes", 0, "", "maximum size in bytes of the VRP and SLURM inputs (default 134217728)"),
		rpkiDropInv:   set.BoolLong("rpki-drop-invalid", 0, "prune RPKI-Invalid prefixes before refinement and aggregation"),
		unknownOrigin: set.StringLong("unknown-origin", 0, "", "policy for origin-unknown prefixes during RPKI pruning: keep, drop, or lookup"),
	}
}

type parsedCommonTail struct {
	match    string
	sources  []string
	timeout  time.Duration
	objects  []string
	stoplist []string
	addr     string
	rpki     rpkiCLIConfig
}

func resolveCommonTail(set *getopt.Set, lf *longFlags, matchRaw, sourcesRaw, serverHost string, getenv func(string) string) (parsedCommonTail, error) {

	match, err := resolveMatchFlag(set, matchRaw)
	if err != nil {
		return parsedCommonTail{}, err
	}

	sources, err := resolveSources(set, sourcesRaw, getenv)
	if err != nil {
		return parsedCommonTail{}, err
	}

	timeout, err := parseTimeoutFlag(*lf.timeoutRaw)
	if err != nil {
		return parsedCommonTail{}, err
	}

	rpkiCfg, err := parseRPKIFlags(lf)
	if err != nil {
		return parsedCommonTail{}, err
	}

	objects, stoplist := splitObjectsAndExcept(set.Args())
	if len(objects) == 0 {
		return parsedCommonTail{}, errors.New("at least one IRR object or prefix is required")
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

func parseRPKIFlags(lf *longFlags) (rpkiCLIConfig, error) {

	rc := rpkiCLIConfig{
		vrpsSource:   strings.TrimSpace(*lf.rpkiVRPs),
		slurmPath:    strings.TrimSpace(*lf.rpkiSLURM),
		useIRRSource: *lf.rpkiIRRSource,
		dropInvalid:  *lf.rpkiDropInv,
	}

	rawAge := strings.TrimSpace(*lf.rpkiMaxAgeRaw)
	rawBytes := strings.TrimSpace(*lf.rpkiMaxBytes)
	rawPolicy := strings.TrimSpace(*lf.unknownOrigin)
	if err := checkRPKIFlagsNeedDropInvalid(&rc, rawAge, rawBytes, rawPolicy); err != nil {
		return rpkiCLIConfig{}, err
	}

	if rc.vrpsSource != "" && rc.useIRRSource {
		return rpkiCLIConfig{}, errors.New("--rpki-vrps and --rpki-irr-source are mutually exclusive")
	}

	if rc.dropInvalid && rc.vrpsSource == "" && !rc.useIRRSource {
		return rpkiCLIConfig{}, errors.New("--rpki-drop-invalid requires --rpki-vrps or --rpki-irr-source")
	}

	if rawAge != "" {
		if rc.useIRRSource {
			return rpkiCLIConfig{}, errors.New("--rpki-max-age can't check --rpki-irr-source, whose pseudo-objects carry no timestamp")
		}

		d, err := time.ParseDuration(rawAge)
		if err != nil || d <= 0 {
			return rpkiCLIConfig{}, fmt.Errorf("invalid --rpki-max-age duration %q (expected positive Go duration like 24h)", rawAge)
		}

		rc.maxAge = d
	}

	if rawBytes != "" {
		if rc.vrpsSource == "" && rc.slurmPath == "" {
			return rpkiCLIConfig{}, errors.New("--rpki-max-bytes limits only the --rpki-vrps and --rpki-slurm inputs")
		}

		n, err := strconv.ParseInt(rawBytes, 10, 64)
		if err != nil || n <= 0 {
			return rpkiCLIConfig{}, fmt.Errorf("invalid --rpki-max-bytes %q (expected a positive number of bytes)", rawBytes)
		}

		rc.maxBytes = n
	}

	rc.unknownPolicy = bgpsieve.UnknownOriginPolicy(strings.ToLower(rawPolicy))
	if !rc.unknownPolicy.IsValid() {
		return rpkiCLIConfig{}, fmt.Errorf("invalid --unknown-origin policy %q (expected keep, drop, or lookup)", *lf.unknownOrigin)
	}

	return rc, nil
}

// checkRPKIFlagsNeedDropInvalid rejects RPKI flags given without
// --rpki-drop-invalid, which would otherwise do nothing and leave the user
// believing the output was validated.
func checkRPKIFlagsNeedDropInvalid(rc *rpkiCLIConfig, rawAge, rawBytes, rawPolicy string) error {

	if rc.dropInvalid {
		return nil
	}

	for _, f := range []struct {
		name string
		set  bool
	}{
		{"--rpki-vrps", rc.vrpsSource != ""},
		{"--rpki-irr-source", rc.useIRRSource},
		{"--rpki-slurm", rc.slurmPath != ""},
		{"--rpki-max-age", rawAge != ""},
		{"--rpki-max-bytes", rawBytes != ""},
		{"--unknown-origin", rawPolicy != ""},
	} {
		if f.set {
			return fmt.Errorf("%s has no effect without --rpki-drop-invalid", f.name)
		}
	}

	return nil
}

func parseTimeoutFlag(raw string) (time.Duration, error) {

	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}

	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid --timeout duration %q (expected positive Go duration like 30s)", raw)
	}

	return d, nil
}

type asnFlagEntry struct {
	flag  string
	value string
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

	defaultSrv := defaultServerForCompat(compat)

	var (
		allowAS23456 = set.Bool('2', "allow routes belonging to AS23456")
		asn32        = set.Bool('3', "assume target router is 32-bit ASN safe")
		af4          = set.Bool('4', "generate IPv4 filters (default)")
		af6          = set.Bool('6', "generate IPv6 filters")
		_            = set.String('a', "", "replacement ASN for empty as-lists/prefix-lists")
		aggCount     = set.Counter('A', "aggregate prefix-lists/route-filters")
		vendorBIRD   = set.Bool('b', "generate BIRD output")
		vendorOBGP   = set.Bool('B', "generate OpenBGPD output (enables -3)")
		asdot        = set.Bool('D', "use asdot notation in as-path (Cisco only)")
		debugCount   = set.Counter('d', "increase debug verbosity")
		genEACL      = set.Bool('E', "generate extended ACL / route-filter / prefix-set")
		customFmt    = set.String('F', "", "generate output in user-defined format")
		_            = set.String('f', "", "generate input as-path access-list")
		_            = set.String('G', "", "generate output as-path access-list")
		hyperAgg     = set.Bool('H', "hyper-aggregation (supernets only)")
		serverHost   = set.String('h', defaultSrv, "IRRd host[:port]")
		localAddr    = set.String('I', "", "local source IP address to bind")
		vendorJun    = set.Bool('J', "generate Juniper JunOS output")
		vendorJSON   = set.Bool('j', "generate JSON output")
		name         = set.String('l', format.DefaultName, "name of generated list")
		maxDepthStr  = set.String('L', "", "limit AS-SET recursion depth")
		maxLenStr    = set.String('m', "", "maximum prefix length")
		matchRaw     = set.String('M', "", "extra match conditions for JunOS route-filters")
		vendorNokia  = set.Bool('N', "generate Nokia SR OS classic CLI output")
		vendorNokiaM = set.Bool('n', "generate Nokia SR OS MD-CLI output")
		genPrefix    = set.Bool('P', "generate prefix-list (default)")
		allowSpecial = set.Bool('p', "allow private, documentation, and reserved ASNs")
		refineLowStr = set.String('r', "", "allow more-specific routes from masklen")
		refineHiStr  = set.String('R', "", "allow more-specific routes up to masklen")
		sequence     = set.Bool('s', "generate sequence numbers (Cisco IOS / Arista EOS)")
		sourcesRaw   = set.String('S', "", "comma-separated IRR sources")
		genASSet     = set.Bool('t', "generate as-set / Juniper as-list-group")
		sequential   = set.Bool('T', "disable IRRd request pipelining")
		vendorHuawei = set.Bool('U', "generate Huawei VRP output")
		asWidthStr   = set.String('W', "", "max ASNs per line (0 for unlimited)")
		validateASNs = set.Bool('w', "validate ASNs against registered routes")
		vendorXR     = set.Bool('X', "generate Cisco IOS XR output")
		afMixed      = set.Bool('x', "generate mixed IPv4/IPv6 filters")
		genRFList    = set.Bool('z', "generate Juniper route-filter-list")

		vendorArista = new(bool)
		vendorMK6    = new(bool)
		vendorHXPL   = new(bool)
		lf           = registerLongFlags(set, compat)
	)

	if compat == bgpsieve.CompatNative {
		vendorArista = set.Bool('e', "generate Arista EOS output")
		vendorMK6 = set.Bool('K', "generate MikroTik RouterOS v6 output")
		vendorHXPL = set.Bool('u', "generate Huawei XPL output")
	}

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
		return nil, err
	}

	if compat == bgpsieve.CompatNative {
		if ambErr := ambiguity.check(set.Args()); ambErr != nil {
			return nil, ambErr
		}
	}

	if *lf.showHelp {
		return nil, errShowHelp
	}

	if *lf.showVersion {
		return nil, errShowVersion
	}

	vendor, err := resolveVendorFlag(set, vendorSelections{
		vendorLong: *lf.vendor,
		bird:       *vendorBIRD,
		openbgpd:   *vendorOBGP,
		juniper:    *vendorJun,
		json:       *vendorJSON,
		nokia:      *vendorNokia,
		nokiaMD:    *vendorNokiaM,
		huawei:     *vendorHuawei,
		huaweiXPL:  *vendorHXPL,
		ciscoXR:    *vendorXR,
		arista:     *vendorArista,
		mikrotik6:  *vendorMK6,
	})
	if err != nil {
		return nil, err
	}

	gen, err := resolveGenerationFlag(set, *genPrefix, *genEACL, *genASSet, *genRFList, false)
	if err != nil {
		return nil, err
	}

	af, err := resolveAddressFamilyFlag(*af4, *af6, *afMixed)
	if err != nil {
		return nil, err
	}

	asNum, err := resolveASNumberFlags(asnFlags, true)
	if err != nil {
		return nil, err
	}

	tail, err := resolveCommonTail(set, lf, *matchRaw, *sourcesRaw, *serverHost, getenv)
	if err != nil {
		return nil, err
	}

	cfg := &cliConfig{
		compat:       compat,
		localAddr:    *localAddr,
		debugLevel:   *debugCount,
		templateDir:  *lf.templateDir,
		timeout:      tail.timeout,
		previousFile: *lf.previousFile,
		rpki:         tail.rpki,
		request: bgpsieve.Request{
			Compat:               compat,
			Backend:              tail.addr,
			Addr:                 tail.addr,
			Sources:              tail.sources,
			Vendor:               vendor,
			Generation:           gen,
			AddressFamily:        af,
			Name:                 *name,
			Objects:              tail.objects,
			Stoplist:             tail.stoplist,
			ASNumber:             asNum,
			ASWidthSet:           set.IsSet('W'),
			ASDot:                *asdot,
			Sequence:             sequenceFor(vendor, gen, *sequence),
			Match:                tail.match,
			AllowMatchDelimiters: true,
			CustomFormat:         *customFmt,
			Aggregate:            *aggCount > 0,
			HyperAggregate:       *hyperAgg || *lf.hyper,
			StripBogons:          *lf.stripBogons,
			ASN32:                *asn32 || vendor == bgpsieve.VendorOpenBGPD,
			AllowAS23456:         *allowAS23456,
			AllowSpecialASNs:     *allowSpecial,
			ValidateASNs:         *validateASNs,
			Sequential:           *sequential,
			MaxPrefixes:          *lf.maxPrefixes,
			MaxASNs:              *lf.maxASNs,
			FailOnMissing:        *lf.failOnMissing,
			NoDelete:             *lf.noDelete,
			RPKIDropInvalid:      tail.rpki.dropInvalid,
			UnknownOriginPolicy:  tail.rpki.unknownPolicy,
			UseServerExclude:     compat == bgpsieve.CompatNative,
		},
	}

	if err := applyNumericFlags(&cfg.request, set, *maxDepthStr, *maxLenStr, *refineLowStr, *refineHiStr, *asWidthStr); err != nil {
		return nil, err
	}

	return cfg, nil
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

	var (
		_            = set.Bool('2', "Nokia SR Linux modifier (only valid after -n)")
		_            = set.Bool('3', "assume 32-bit ASN support (default no-op in bgpq4)")
		af4          = set.Bool('4', "generate IPv4 filters (default)")
		af6          = set.Bool('6', "generate IPv6 filters")
		_            = set.Bool('7', "MikroTik RouterOS v7 modifier (only valid after -K)")
		_            = set.String('a', "", "replacement ASN for empty OpenBGPD prefix-lists")
		aggCount     = set.Counter('A', "aggregate prefix-lists/route-filters")
		_            = set.Bool('b', "generate BIRD output")
		_            = set.Bool('B', "generate OpenBGPD output")
		_            = set.Bool('D', "unsupported in bgpq4")
		debugCount   = set.Counter('d', "increase debug verbosity")
		genEACL      = set.Bool('E', "generate extended ACL / route-filter / prefix-set")
		_            = set.Bool('e', "generate Arista EOS output")
		customFmt    = set.String('F', "", "generate output in user-defined format")
		_            = set.String('f', "", "generate input as-path access-list")
		_            = set.String('G', "", "generate output as-path access-list")
		_            = set.String('H', "", "generate origin as-lists (JunOS only)")
		serverHost   = set.String('h', defaultServerBgpq4, "IRRd host[:port]")
		_            = set.Bool('J', "generate Juniper JunOS output")
		_            = set.Bool('j', "generate JSON output")
		_            = set.Bool('K', "generate MikroTik RouterOS v6 output (-K7 for v7)")
		name         = set.String('l', format.DefaultName, "name of generated list")
		maxDepthStr  = set.String('L', "", "limit AS-SET recursion depth")
		maxLenStr    = set.String('m', "", "maximum prefix length")
		matchRaw     = set.String('M', "", "extra match conditions for JunOS route-filters")
		_            = set.Bool('N', "generate Nokia SR OS classic CLI output")
		_            = set.Bool('n', "generate Nokia SR OS MD-CLI output (-n2 for SR Linux)")
		allowSpecial = set.Bool('p', "allow special ASNs including AS23456 and private ranges")
		refineLowStr = set.String('r', "", "allow more-specific routes from masklen")
		refineHiStr  = set.String('R', "", "allow more-specific routes up to masklen")
		sequence     = set.Bool('s', "generate sequence numbers (Cisco IOS / Arista EOS)")
		sourcesRaw   = set.String('S', "", "comma-separated IRR sources")
		genASSet     = set.Bool('t', "generate as-set (OpenBGPD, BIRD, JSON)")
		sequential   = set.Bool('T', "disable IRRd request pipelining")
		_            = set.Bool('U', "generate Huawei VRP output")
		_            = set.Bool('u', "generate Huawei XPL output")
		showVerShort = set.Bool('v', "print version and exit")
		asWidthStr   = set.String('W', "", "max ASNs per line (0 for unlimited)")
		validateASNs = set.Bool('w', "validate ASNs against registered routes")
		_            = set.Bool('X', "generate Cisco IOS XR output")
		genRFList    = set.Bool('z', "generate Juniper route-filter-list")
		lf           = registerLongFlags(set, bgpsieve.CompatBgpq4)
	)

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
		return nil, err
	}

	if *lf.showHelp {
		return nil, errShowHelp
	}

	if *lf.showVersion || *showVerShort {
		return nil, errShowVersion
	}

	vendor, err = finalizeBgpq4Vendor(vendor, *lf.vendor)
	if err != nil {
		return nil, err
	}

	gen, err := resolveGenerationFlag(set, false, *genEACL, *genASSet, *genRFList, set.IsSet('H'))
	if err != nil {
		return nil, err
	}

	af, err := resolveAddressFamilyFlag(*af4, *af6, false)
	if err != nil {
		return nil, err
	}

	asNum, err := resolveASNumberFlags(asnFlags, false)
	if err != nil {
		return nil, err
	}

	tail, err := resolveCommonTail(set, lf, *matchRaw, *sourcesRaw, *serverHost, getenv)
	if err != nil {
		return nil, err
	}

	cfg := &cliConfig{
		compat:       bgpsieve.CompatBgpq4,
		debugLevel:   *debugCount,
		templateDir:  *lf.templateDir,
		timeout:      tail.timeout,
		previousFile: *lf.previousFile,
		rpki:         tail.rpki,
		request: bgpsieve.Request{
			Compat:               bgpsieve.CompatBgpq4,
			Backend:              tail.addr,
			Addr:                 tail.addr,
			Sources:              tail.sources,
			Vendor:               vendor,
			Generation:           gen,
			AddressFamily:        af,
			Name:                 *name,
			Objects:              tail.objects,
			Stoplist:             tail.stoplist,
			ASNumber:             asNum,
			ASWidthSet:           set.IsSet('W'),
			Sequence:             sequenceFor(vendor, gen, *sequence),
			Match:                tail.match,
			AllowMatchDelimiters: true,
			CustomFormat:         *customFmt,
			Aggregate:            *aggCount > 0,
			HyperAggregate:       *lf.hyper,
			StripBogons:          *lf.stripBogons,
			ASN32:                true,
			AllowAS23456:         *allowSpecial,
			AllowSpecialASNs:     *allowSpecial,
			ValidateASNs:         *validateASNs,
			Sequential:           *sequential,
			MaxPrefixes:          *lf.maxPrefixes,
			MaxASNs:              *lf.maxASNs,
			FailOnMissing:        *lf.failOnMissing,
			NoDelete:             *lf.noDelete,
			RPKIDropInvalid:      tail.rpki.dropInvalid,
			UnknownOriginPolicy:  tail.rpki.unknownPolicy,
			UseAQuery:            !tail.rpki.dropInvalid,
			UseServerExclude:     true,
		},
	}

	if err := applyNumericFlags(&cfg.request, set, *maxDepthStr, *maxLenStr, *refineLowStr, *refineHiStr, *asWidthStr); err != nil {
		return nil, err
	}

	return cfg, nil
}

var bgpq4VendorFlags = map[string]bgpsieve.Vendor{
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
	if v, ok := bgpq4VendorFlags[short]; ok {
		if *vendor != "" {
			return errors.New("-b, -B, -e, -F, -J, -j, -K[7], -N, -n[2], -U, -u, and -X are mutually exclusive")
		}

		*vendor = v
		return nil
	}

	switch short {
	case "2":
		if *vendor != bgpsieve.VendorNokiaMD {
			return errors.New("'2' can only be used after -n")
		}

		*vendor = bgpsieve.VendorNokiaSRL

	case "7":
		if *vendor != bgpsieve.VendorMikroTik6 {
			return errors.New("'7' can only be used after -K")
		}

		*vendor = bgpsieve.VendorMikroTik7

	case "D":
		return errors.New("-D is not supported in bgpq4 mode")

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
		return "", errors.New("short vendor flags and --vendor are mutually exclusive")
	}

	if longVendor != "" {
		return bgpsieve.Vendor(longVendor), nil
	}

	if shortVendor == "" {
		return bgpsieve.VendorCisco, nil
	}

	return shortVendor, nil
}

type vendorSelections struct {
	vendorLong string
	bird       bool
	openbgpd   bool
	juniper    bool
	json       bool
	nokia      bool
	nokiaMD    bool
	huawei     bool
	huaweiXPL  bool
	ciscoXR    bool
	arista     bool
	mikrotik6  bool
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
		return "", errors.New("-b, -B, -e, -F, -J, -j, -K, -N, -n, -U, -u, -X, and --vendor are mutually exclusive")
	}

	if chosen == "" {
		return bgpsieve.VendorCisco, nil
	}

	return chosen, nil
}

func resolveGenerationFlag(set *getopt.Set, genPrefix, genEACL, genASSet, genRFList, genASList bool) (bgpsieve.Generation, error) {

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
		return "", errors.New("-E, -f, -G, -H, -P, -t, and -z are mutually exclusive")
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
		return "", errors.New("-4, -6, and -x are mutually exclusive")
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

	a, err := asn.Parse(raw)
	if err != nil {
		return 0, err
	}

	if !allowZero && a == 0 {
		return 0, asn.ErrInvalidASN
	}

	return a, nil
}

func resolveMatchFlag(set *getopt.Set, raw string) (string, error) {
	if !set.IsSet('M') {
		return "", nil
	}

	return format.UnescapeMatch(raw)
}

func applyNumericFlags(req *bgpsieve.Request, set *getopt.Set, maxDepthStr, maxLenStr, refineLowStr, refineHiStr, asWidthStr string) error {

	if set.IsSet('L') {
		v, err := strconv.Atoi(maxDepthStr)
		if err != nil || v < 1 {
			return fmt.Errorf("invalid maximum recursion (-L): %q", maxDepthStr)
		}

		req.MaxDepth = v
	}

	if set.IsSet('m') {
		v, err := parsePositiveUint8(maxLenStr)
		if err != nil {
			return fmt.Errorf("invalid max prefix length (-m): %q", maxLenStr)
		}

		req.MaxLen = v
	}

	if set.IsSet('r') {
		v, err := parsePositiveUint8(refineLowStr)
		if err != nil {
			return fmt.Errorf("invalid refine low (-r): %q", refineLowStr)
		}

		req.RefineLow = v
	}

	if set.IsSet('R') {
		v, err := parsePositiveUint8(refineHiStr)
		if err != nil {
			return fmt.Errorf("invalid refine high (-R): %q", refineHiStr)
		}

		req.RefineHigh = v
	}

	if set.IsSet('W') {
		v, err := strconv.Atoi(asWidthStr)
		if err != nil || v < 0 {
			return fmt.Errorf("invalid AS width (-W): %q", asWidthStr)
		}

		req.ASWidth = v
	}

	return nil
}

func parsePositiveUint8(raw string) (uint8, error) {

	v, err := strconv.ParseUint(raw, 10, 8)
	if err != nil || v == 0 {
		return 0, fmt.Errorf("must be a positive integer: %q", raw)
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

func splitObjectsAndExcept(args []string) (objects, stoplist []string) {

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
