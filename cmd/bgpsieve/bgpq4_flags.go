package main

import (
	"github.com/pborman/getopt/v2"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
)

type bgpq4Flags struct {
	af4          *bool
	af6          *bool
	aggCount     *int
	debugCount   *int
	genEACL      *bool
	customFmt    *string
	serverHost   *string
	name         *string
	maxDepthStr  *string
	maxLenStr    *string
	matchRaw     *string
	allowSpecial *bool
	refineLowStr *string
	refineHiStr  *string
	sequence     *bool
	sourcesRaw   *string
	genASSet     *bool
	sequential   *bool
	showVerShort *bool
	asWidthStr   *string
	validateASNs *bool
	genRFList    *bool
	longFlag     *longFlags
}

func registerBgpq4Flags(set *getopt.Set) *bgpq4Flags {

	_ = set.Bool('2', "Nokia SR Linux modifier (only valid after -n)")
	_ = set.Bool('3', "assume 32-bit ASN support (default no-op in bgpq4)")
	_ = set.Bool('7', "MikroTik RouterOS v7 modifier (only valid after -K)")
	_ = set.String('a', "", "replacement ASN for empty OpenBGPD prefix-lists")
	_ = set.Bool('b', "generate BIRD output")
	_ = set.Bool('B', "generate OpenBGPD output")
	_ = set.Bool('D', "unsupported in bgpq4")
	_ = set.Bool('e', "generate Arista EOS output")
	_ = set.String('f', "", "generate input as-path access-list")
	_ = set.String('G', "", "generate output as-path access-list")
	_ = set.String('H', "", "generate origin as-lists (JunOS only)")
	_ = set.Bool('J', "generate Juniper JunOS output")
	_ = set.Bool('j', "generate JSON output")
	_ = set.Bool('K', "generate MikroTik RouterOS v6 output (-K7 for v7)")
	_ = set.Bool('N', "generate Nokia SR OS classic CLI output")
	_ = set.Bool('n', "generate Nokia SR OS MD-CLI output (-n2 for SR Linux)")
	_ = set.Bool('U', "generate Huawei VRP output")
	_ = set.Bool('u', "generate Huawei XPL output")
	_ = set.Bool('X', "generate Cisco IOS XR output")

	return &bgpq4Flags{
		af4:          set.Bool('4', "generate IPv4 filters (default)"),
		af6:          set.Bool('6', "generate IPv6 filters"),
		aggCount:     set.Counter('A', "aggregate prefix-lists/route-filters"),
		debugCount:   set.Counter('d', "increase debug verbosity"),
		genEACL:      set.Bool('E', "generate extended ACL / route-filter / prefix-set"),
		customFmt:    set.String('F', "", "generate output in user-defined format"),
		serverHost:   set.String('h', defaultServerBgpq4, "IRRd host[:port]"),
		name:         set.String('l', format.DefaultName, "name of generated list"),
		maxDepthStr:  set.String('L', "", "limit AS-SET recursion depth"),
		maxLenStr:    set.String('m', "", "maximum prefix length"),
		matchRaw:     set.String('M', "", "extra match conditions for JunOS route-filters"),
		allowSpecial: set.Bool('p', "allow special ASNs including AS23456 and private ranges"),
		refineLowStr: set.String('r', "", "allow more-specific routes from masklen"),
		refineHiStr:  set.String('R', "", "allow more-specific routes up to masklen"),
		sequence:     set.Bool('s', "generate sequence numbers (Cisco IOS / Arista EOS)"),
		sourcesRaw:   set.String('S', "", "comma-separated IRR sources"),
		genASSet:     set.Bool('t', "generate as-set (OpenBGPD, BIRD, JSON)"),
		sequential:   set.Bool('T', "disable IRRd request pipelining"),
		showVerShort: set.Bool('v', "print version and exit"),
		asWidthStr:   set.String('W', "", "max ASNs per line (0 for unlimited)"),
		validateASNs: set.Bool('w', "validate ASNs against registered routes"),
		genRFList:    set.Bool('z', "generate Juniper route-filter-list"),
		longFlag:     registerLongFlags(set, bgpsieve.CompatBgpq4),
	}
}
