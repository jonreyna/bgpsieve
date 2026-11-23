package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/pborman/getopt/v2"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
)

const defaultServer = "whois.radb.net:43"

var (
	errShowHelp    = errors.New("show help")
	errShowVersion = errors.New("show version")
)

type cliConfig struct {
	request     bgpsieve.Request
	localAddr   string
	debugLevel  int
	templateDir string
}

func parseCLIArgs(args []string, getenv func(string) string) (*cliConfig, error) {

	if len(args) == 0 {
		args = []string{"bgpsieve"}
	}

	set := getopt.New()
	set.SetUsage(func() {})

	var (
		allowAS23456 = set.Bool('2', "allow routes belonging to AS23456")
		asn32        = set.Bool('3', "assume target router is 32-bit ASN safe")
		af4          = set.Bool('4', "generate IPv4 filters (default)")
		af6          = set.Bool('6', "generate IPv6 filters")
		replaceASN   = set.String('a', "", "replacement ASN for empty as-lists/prefix-lists")
		aggCount     = set.Counter('A', "aggregate prefix-lists/route-filters")
		vendorBIRD   = set.Bool('b', "generate BIRD output")
		vendorOBGP   = set.Bool('B', "generate OpenBGPD output (enables -3)")
		asdot        = set.Bool('D', "use asdot notation in as-path (Cisco only)")
		debugCount   = set.Counter('d', "increase debug verbosity")
		genEACL      = set.Bool('E', "generate extended ACL / route-filter / prefix-set")
		customFmt    = set.String('F', "", "generate output in user-defined format")
		genASPath    = set.String('f', "", "generate input as-path access-list")
		genOASPath   = set.String('G', "", "generate output as-path access-list")
		hyperAgg     = set.Bool('H', "hyper-aggregation (supernets only)")
		serverHost   = set.String('h', defaultServer, "IRRd host[:port]")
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
		sequence     = set.Bool('s', "generate sequence numbers (Cisco IOS only)")
		sourcesRaw   = set.String('S', "", "comma-separated IRR sources")
		genASSet     = set.Bool('t', "generate as-set / Juniper as-list-group")
		sequential   = set.Bool('T', "disable IRRd request pipelining")
		vendorHuawei = set.Bool('U', "generate Huawei VRP output")
		asWidthStr   = set.String('W', "", "max ASNs per line (0 for unlimited)")
		validateASNs = set.Bool('w', "validate ASNs against registered routes")
		vendorXR     = set.Bool('X', "generate Cisco IOS XR output")
		afMixed      = set.Bool('x', "generate mixed IPv4/IPv6 filters")
		genRFList    = set.Bool('z', "generate Juniper route-filter-list")

		showHelp    = set.BoolLong("help", 0, "show usage and exit")
		showVersion = set.BoolLong("version", 0, "show version and exit")
		stripBogons = set.BoolLong("strip-bogons", 0, "strip bogon/martian prefixes")
		maxPrefixes = set.IntLong("max-prefixes", 0, 0, "fail if final prefix count exceeds limit")
		templateDir = set.StringLong("template-dir", 0, "", "directory of startup *.tmpl vendor plugins")
		vendorLong  = set.StringLong("vendor", 0, "", "vendor name (for example, template:arista)")
	)

	if err := set.Getopt(args, nil); err != nil {
		return nil, err
	}

	if *showHelp {
		return nil, errShowHelp
	}

	if *showVersion {
		return nil, errShowVersion
	}

	vendor, err := resolveVendorFlag(set, *vendorLong, *vendorBIRD, *vendorOBGP, *vendorJun, *vendorJSON, *vendorNokia, *vendorNokiaM, *vendorHuawei, *vendorXR)
	if err != nil {
		return nil, err
	}

	gen, err := resolveGenerationFlag(set, *genPrefix, *genEACL, *genASSet, *genRFList)
	if err != nil {
		return nil, err
	}

	af, err := resolveAddressFamilyFlag(*af4, *af6, *afMixed)
	if err != nil {
		return nil, err
	}

	asNum, err := resolveASNumberFlags(set, *replaceASN, *genASPath, *genOASPath)
	if err != nil {
		return nil, err
	}

	match := ""
	if set.IsSet('M') {
		match, err = format.UnescapeMatch(*matchRaw)
		if err != nil {
			return nil, err
		}
	}

	sources, err := resolveSources(set, *sourcesRaw, getenv)
	if err != nil {
		return nil, err
	}

	objects, stoplist := splitObjectsAndExcept(set.Args())
	if len(objects) == 0 {
		return nil, errors.New("at least one IRR object or prefix is required")
	}

	addr, err := irrd.NormalizeAddr(*serverHost)
	if err != nil {
		return nil, fmt.Errorf("invalid server address %q: %w", *serverHost, err)
	}

	cfg := &cliConfig{
		localAddr:   *localAddr,
		debugLevel:  *debugCount,
		templateDir: *templateDir,
		request: bgpsieve.Request{
			Backend:          addr,
			Addr:             addr,
			Sources:          sources,
			Vendor:           vendor,
			Generation:       gen,
			AddressFamily:    af,
			Name:             *name,
			Objects:          objects,
			Stoplist:         stoplist,
			ASNumber:         asNum,
			ASWidthSet:       set.IsSet('W'),
			ASDot:            *asdot,
			Sequence:         *sequence,
			Match:            match,
			CustomFormat:     *customFmt,
			Aggregate:        *aggCount > 0,
			HyperAggregate:   *hyperAgg,
			StripBogons:      *stripBogons,
			ASN32:            *asn32 || vendor == bgpsieve.VendorOpenBGPD,
			AllowAS23456:     *allowAS23456,
			AllowSpecialASNs: *allowSpecial,
			ValidateASNs:     *validateASNs,
			Sequential:       *sequential,
			MaxPrefixes:      *maxPrefixes,
		},
	}

	if err := applyNumericFlags(&cfg.request, set, *maxDepthStr, *maxLenStr, *refineLowStr, *refineHiStr, *asWidthStr); err != nil {
		return nil, err
	}

	return cfg, nil
}

func resolveVendorFlag(
	set *getopt.Set,
	vendorLong string,
	vBIRD, vOBGP, vJun, vJSON, vNokia, vNokiaM, vHuawei, vXR bool,
) (bgpsieve.Vendor, error) {

	var chosen bgpsieve.Vendor
	count := 0
	pick := func(v bgpsieve.Vendor) {
		chosen = v
		count++
	}

	if vBIRD {
		pick(bgpsieve.VendorBIRD)
	}

	if vOBGP {
		pick(bgpsieve.VendorOpenBGPD)
	}

	if set.IsSet('F') {
		pick(bgpsieve.VendorFormat)
	}

	if vJun {
		pick(bgpsieve.VendorJuniper)
	}

	if vJSON {
		pick(bgpsieve.VendorJSON)
	}

	if vNokia {
		pick(bgpsieve.VendorNokia)
	}

	if vNokiaM {
		pick(bgpsieve.VendorNokiaMD)
	}

	if vHuawei {
		pick(bgpsieve.VendorHuawei)
	}

	if vXR {
		pick(bgpsieve.VendorCiscoXR)
	}

	if vendorLong != "" {
		pick(bgpsieve.Vendor(vendorLong))
	}

	if count > 1 {
		return "", errors.New("-b, -B, -F, -J, -j, -N, -n, -U, -X, and --vendor are mutually exclusive")
	}

	if chosen == "" {
		return bgpsieve.VendorCisco, nil
	}

	return chosen, nil
}

func resolveGenerationFlag(set *getopt.Set, genPrefix, genEACL, genASSet, genRFList bool) (bgpsieve.Generation, error) {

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

	if genASSet {
		pick(bgpsieve.GenASSet)
	}

	if genRFList {
		pick(bgpsieve.GenRouteFilterList)
	}

	if count > 1 {
		return "", errors.New("-E, -f, -G, -P, -t, and -z are mutually exclusive")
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

func resolveASNumberFlags(set *getopt.Set, replaceASN, asPathASN, oasPathASN string) (asn.ASN, error) {

	var out asn.ASN
	if set.IsSet('a') {
		a, err := parseFlagASN(replaceASN, false)
		if err != nil {
			return 0, fmt.Errorf("invalid -a ASN %q: %w", replaceASN, err)
		}

		out = a
	}

	if set.IsSet('f') {
		a, err := parseFlagASN(asPathASN, true)
		if err != nil {
			return 0, fmt.Errorf("invalid -f ASN %q: %w", asPathASN, err)
		}

		out = a
	}

	if set.IsSet('G') {
		a, err := parseFlagASN(oasPathASN, false)
		if err != nil {
			return 0, fmt.Errorf("invalid -G ASN %q: %w", oasPathASN, err)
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
