package main

import (
	"github.com/pborman/getopt/v2"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
)

type standardFlags struct {
	allowAS23456 *bool
	asn32        *bool
	af4          *bool
	af6          *bool
	aggCount     *int
	vendorBIRD   *bool
	vendorOBGP   *bool
	asdot        *bool
	debugCount   *int
	genEACL      *bool
	customFmt    *string
	hyperAgg     *bool
	serverHost   *string
	localAddr    *string
	vendorJun    *bool
	vendorJSON   *bool
	name         *string
	maxDepthStr  *string
	maxLenStr    *string
	matchRaw     *string
	vendorNokia  *bool
	vendorNokiaM *bool
	genPrefix    *bool
	allowSpecial *bool
	refineLowStr *string
	refineHiStr  *string
	sequence     *bool
	sourcesRaw   *string
	genASSet     *bool
	sequential   *bool
	vendorHuawei *bool
	asWidthStr   *string
	validateASNs *bool
	vendorXR     *bool
	afMixed      *bool
	genRFList    *bool
	vendorArista *bool
	vendorMK6    *bool
	vendorHXPL   *bool
	longFlag     *longFlags
}

func registerStandardFlags(set *getopt.Set, compat bgpsieve.Compat) *standardFlags {

	defaultSrv := defaultServerForCompat(compat)

	_ = set.String('a', "", "replacement ASN for empty as-lists/prefix-lists")
	_ = set.String('f', "", "generate input as-path access-list")
	_ = set.String('G', "", "generate output as-path access-list")

	flags := &standardFlags{
		allowAS23456: set.Bool('2', "allow routes belonging to AS23456"),
		asn32:        set.Bool('3', "assume target router is 32-bit ASN safe"),
		af4:          set.Bool('4', "generate IPv4 filters (default)"),
		af6:          set.Bool('6', "generate IPv6 filters"),
		aggCount:     set.Counter('A', "aggregate prefix-lists/route-filters"),
		vendorBIRD:   set.Bool('b', "generate BIRD output"),
		vendorOBGP:   set.Bool('B', "generate OpenBGPD output (enables -3)"),
		asdot:        set.Bool('D', "use asdot notation in as-path (Cisco only)"),
		debugCount:   set.Counter('d', "increase debug verbosity"),
		genEACL:      set.Bool('E', "generate extended ACL / route-filter / prefix-set"),
		customFmt:    set.String('F', "", "generate output in user-defined format"),
		hyperAgg:     set.Bool('H', "hyper-aggregation (supernets only)"),
		serverHost:   set.String('h', defaultSrv, "IRRd host[:port]"),
		localAddr:    set.String('I', "", "local source IP address to bind"),
		vendorJun:    set.Bool('J', "generate Juniper JunOS output"),
		vendorJSON:   set.Bool('j', "generate JSON output"),
		name:         set.String('l', format.DefaultName, "name of generated list"),
		maxDepthStr:  set.String('L', "", "limit AS-SET recursion depth"),
		maxLenStr:    set.String('m', "", "maximum prefix length"),
		matchRaw:     set.String('M', "", "extra match conditions for JunOS route-filters"),
		vendorNokia:  set.Bool('N', "generate Nokia SR OS classic CLI output"),
		vendorNokiaM: set.Bool('n', "generate Nokia SR OS MD-CLI output"),
		genPrefix:    set.Bool('P', "generate prefix-list (default)"),
		allowSpecial: set.Bool('p', "allow private, documentation, and reserved ASNs"),
		refineLowStr: set.String('r', "", "allow more-specific routes from masklen"),
		refineHiStr:  set.String('R', "", "allow more-specific routes up to masklen"),
		sequence:     set.Bool('s', "generate sequence numbers (Cisco IOS / Arista EOS)"),
		sourcesRaw:   set.String('S', "", "comma-separated IRR sources"),
		genASSet:     set.Bool('t', "generate as-set / Juniper as-list-group"),
		sequential:   set.Bool('T', "disable IRRd request pipelining"),
		vendorHuawei: set.Bool('U', "generate Huawei VRP output"),
		asWidthStr:   set.String('W', "", "max ASNs per line (0 for unlimited)"),
		validateASNs: set.Bool('w', "validate ASNs against registered routes"),
		vendorXR:     set.Bool('X', "generate Cisco IOS XR output"),
		afMixed:      set.Bool('x', "generate mixed IPv4/IPv6 filters"),
		genRFList:    set.Bool('z', "generate Juniper route-filter-list"),
		vendorArista: new(bool),
		vendorMK6:    new(bool),
		vendorHXPL:   new(bool),
		longFlag:     registerLongFlags(set, compat),
	}

	if compat == bgpsieve.CompatNative {
		flags.vendorArista = set.Bool('e', "generate Arista EOS output")
		flags.vendorMK6 = set.Bool('K', "generate MikroTik RouterOS v6 output")
		flags.vendorHXPL = set.Bool('u', "generate Huawei XPL output")
	}

	return flags
}
