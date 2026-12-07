package format_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/radix"
)

var updateGolden = flag.Bool("update", false, "update golden files in testdata/") //nolint:gochecknoglobals // golden-file update flag

func buildV4Tree(t *testing.T, aggregate bool, prefixes ...string) *radix.Tree {

	t.Helper()
	tree := radix.NewTree(false)
	for _, s := range prefixes {
		tree.Insert(netip.MustParsePrefix(s))
	}

	if aggregate {
		tree.Aggregate()
	}

	return tree
}

func buildV6Tree(t *testing.T, aggregate bool, prefixes ...string) *radix.Tree {

	t.Helper()
	tree := radix.NewTree(true)
	for _, s := range prefixes {
		tree.Insert(netip.MustParsePrefix(s))
	}

	if aggregate {
		tree.Aggregate()
	}

	return tree
}

func buildASNSet(asns ...asn.ASN) *asn.Set {

	s := asn.NewSet()
	for _, a := range asns {
		s.Add(a)
	}

	return s
}

func assertGolden(t *testing.T, goldenName, got string) {

	t.Helper()
	path := filepath.Join("testdata", goldenName+".golden")

	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}

		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatalf("write golden %s: %v", path, err)
		}

		return
	}

	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to create)", path, err)
	}

	want := string(wantBytes)
	if got != want {
		t.Errorf("golden mismatch for %s:\n--- got ---\n%s--- want ---\n%s", goldenName, got, want)
	}
}

func TestGoldenMatrix(t *testing.T) {

	t.Parallel()

	reg := format.DefaultRegistry()

	// Prefix tree with exact, le-only, and ge+le aggregated entries (including son chain).
	v4Agg := buildV4Tree(t, true,
		"10.0.0.0/22",
		"10.0.0.0/24",
		"10.0.1.0/24",
		"192.0.2.0/24",
		"192.0.2.0/25",
		"192.0.2.128/25",
	)
	v4Exact := buildV4Tree(t, false, "10.0.0.0/24", "192.0.2.0/24")
	v6Agg := buildV6Tree(t, true, "2001:db8::/32", "2001:db8::/33", "2001:db8:8000::/33")
	v6Exact := buildV6Tree(t, false, "2001:db8::/32", "2001:db8:1::/48")

	asnsBasic := buildASNSet(100, 200, 300, 400, 500, 65535, 196618)
	asnsRanges := buildASNSet(100, 101, 102, 105, 200, 201, 300, 400, 500, 600, 700)

	cases := []struct {
		name   string
		vendor format.Vendor
		res    *format.Result
		opts   *format.Options
	}{
		// Cisco IOS
		{
			name:   "cisco_prefix_v4_agg_seq",
			vendor: format.VendorCisco,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "ELTEL", Sequence: true},
		},
		{
			name:   "cisco_prefix_v6_empty_seq",
			vendor: format.VendorCisco,
			res:    &format.Result{V6: radix.NewTree(true)},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "EMPTY6", IPv6: true, Sequence: true},
		},
		{
			name:   "cisco_eacl_v4_agg_and_host32",
			vendor: format.VendorCisco,
			res: &format.Result{
				V4: buildV4Tree(t, true,
					"0.0.0.0/0",
					"10.0.0.0/23",
					"10.0.0.0/24",
					"10.0.1.0/24",
					"192.0.2.1/32",
					"198.51.100.0/24",
				),
			},
			opts: &format.Options{Generation: format.GenEACL, Name: "ACL1"},
		},
		{
			name:   "cisco_eacl_empty",
			vendor: format.VendorCisco,
			res:    &format.Result{V4: radix.NewTree(false)},
			opts:   &format.Options{Generation: format.GenEACL, Name: "ACL_EMPTY"},
		},
		{
			name:   "cisco_aspath_asdot",
			vendor: format.VendorCisco,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "AS_IN", ASNumber: 100, ASDot: true},
		},
		{
			name:   "cisco_aspath_zero_single",
			vendor: format.VendorCisco,
			res:    &format.Result{ASNs: buildASNSet(20597)},
			opts:   &format.Options{Generation: format.GenASPath, Name: "RS_IN", ASNumber: 0},
		},
		{
			name:   "cisco_aspath_zero_asdot",
			vendor: format.VendorCisco,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "RS_IN", ASDot: true},
		},
		{
			name:   "cisco_aspath_zero_bgpq3",
			vendor: format.VendorCisco,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "RS_IN", Bgpq3Format: true},
		},
		{
			name:   "cisco_oaspath_asdot",
			vendor: format.VendorCisco,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenOASPath, Name: "AS_OUT", ASNumber: 196618, ASDot: true},
		},
		{
			name:   "cisco_aspath_empty",
			vendor: format.VendorCisco,
			res:    &format.Result{ASNs: asn.NewSet()},
			opts:   &format.Options{Generation: format.GenASPath, Name: "AS_EMPTY", ASNumber: 100},
		},

		// Cisco IOS XR
		{
			name:   "ciscoxr_prefix_v4_agg",
			vendor: format.VendorCiscoXR,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "XR_PFX"},
		},
		{
			name:   "ciscoxr_aspath_zero",
			vendor: format.VendorCiscoXR,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "XR_IN", ASNumber: 0},
		},
		{
			name:   "ciscoxr_aspath_peer",
			vendor: format.VendorCiscoXR,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "XR_PEER", ASNumber: 100},
		},
		{
			name:   "ciscoxr_oaspath",
			vendor: format.VendorCiscoXR,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenOASPath, Name: "XR_OUT", ASNumber: 100},
		},

		// Juniper JunOS
		{
			name:   "juniper_prefix_mixed",
			vendor: format.VendorJuniper,
			res:    &format.Result{V4: v4Exact, V6: v6Exact},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "JUN_PFX", MixedAF: true},
		},
		{
			name:   "juniper_eacl_term_match_agg",
			vendor: format.VendorJuniper,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenEACL, Name: "eltel/specifics", Match: "community blackhole"},
		},
		{
			name:   "juniper_eacl_plain_empty_mixed",
			vendor: format.VendorJuniper,
			res:    &format.Result{V4: radix.NewTree(false), V6: radix.NewTree(true)},
			opts:   &format.Options{Generation: format.GenEACL, Name: "EMPTY_POL", MixedAF: true},
		},
		{
			name:   "juniper_rflist_mixed_agg",
			vendor: format.VendorJuniper,
			res:    &format.Result{V4: v4Agg, V6: v6Agg},
			opts:   &format.Options{Generation: format.GenRouteFilterList, Name: "RFL1", MixedAF: true},
		},
		{
			name:   "juniper_rflist_empty_v6",
			vendor: format.VendorJuniper,
			res:    &format.Result{V6: radix.NewTree(true)},
			opts:   &format.Options{Generation: format.GenRouteFilterList, Name: "RFL6", IPv6: true},
		},
		{
			name:   "juniper_aspath_peer_65535",
			vendor: format.VendorJuniper,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "JUN_AS", ASNumber: 65535},
		},
		{
			name:   "juniper_aspath_empty",
			vendor: format.VendorJuniper,
			res:    &format.Result{ASNs: asn.NewSet()},
			opts:   &format.Options{Generation: format.GenASPath, Name: "JUN_EMPTY", ASNumber: 100},
		},
		{
			name:   "juniper_oaspath",
			vendor: format.VendorJuniper,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenOASPath, Name: "JUN_OAS", ASNumber: 100},
		},
		{
			name:   "juniper_aslist_ranges",
			vendor: format.VendorJuniper,
			res:    &format.Result{ASNs: asnsRanges},
			opts:   &format.Options{Generation: format.GenASSet, Name: "JUN_LIST", ASWidth: 4},
		},
		{
			name:   "juniper_aslist_empty_replacement",
			vendor: format.VendorJuniper,
			res:    &format.Result{ASNs: asn.NewSet()},
			opts:   &format.Options{Generation: format.GenASSet, Name: "JUN_LIST_EMPTY", ASNumber: 65534},
		},
		{
			name:   "juniper_aslist_empty_no_replacement",
			vendor: format.VendorJuniper,
			res:    &format.Result{ASNs: asn.NewSet()},
			opts:   &format.Options{Generation: format.GenASSet, Name: "JUN_LIST_NONE"},
		},

		// JSON
		{
			name:   "json_prefix_mixed_agg",
			vendor: format.VendorJSON,
			res:    &format.Result{V4: v4Agg, V6: v6Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "JSON_PFX", MixedAF: true},
		},
		{
			name:   "json_prefix_legacy_slash",
			vendor: format.VendorJSON,
			res:    &format.Result{V4: v4Exact},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "LEGACY", EscapeJSONSlash: true},
		},
		{
			name:   "json_aspath",
			vendor: format.VendorJSON,
			res:    &format.Result{ASNs: asnsRanges},
			opts:   &format.Options{Generation: format.GenASPath, Name: "JSON_AS", ASWidth: 4},
		},

		// BIRD
		{
			name:   "bird_prefix_v4_agg",
			vendor: format.VendorBIRD,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "BIRD_PFX"},
		},
		{
			name:   "bird_aspath",
			vendor: format.VendorBIRD,
			res:    &format.Result{ASNs: asnsRanges},
			opts:   &format.Options{Generation: format.GenASPath, Name: "BIRD_AS", ASWidth: 4},
		},

		// OpenBGPD
		{
			name:   "openbgpd_prefix_named_agg",
			vendor: format.VendorOpenBGPD,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "OBGP"},
		},
		{
			name:   "openbgpd_prefix_default_empty",
			vendor: format.VendorOpenBGPD,
			res:    &format.Result{V4: radix.NewTree(false)},
			opts:   &format.Options{Generation: format.GenPrefixList},
		},
		{
			name:   "openbgpd_prefix_empty_deny_asn",
			vendor: format.VendorOpenBGPD,
			res:    &format.Result{V4: radix.NewTree(false)},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "OBGP", ASNumber: 20597},
		},
		{
			name:   "openbgpd_eacl_prefixset",
			vendor: format.VendorOpenBGPD,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenEACL, Name: "OBGP_SET"},
		},
		{
			name:   "openbgpd_aspath",
			vendor: format.VendorOpenBGPD,
			res:    &format.Result{ASNs: buildASNSet(100, 200)},
			opts:   &format.Options{Generation: format.GenASPath, ASNumber: 100},
		},
		{
			name:   "openbgpd_oaspath_empty",
			vendor: format.VendorOpenBGPD,
			res:    &format.Result{ASNs: asn.NewSet()},
			opts:   &format.Options{Generation: format.GenOASPath, ASNumber: 100},
		},
		{
			name:   "openbgpd_asset",
			vendor: format.VendorOpenBGPD,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASSet, Name: "OBGP_AS", ASWidth: 3},
		},

		// Nokia SR OS Classic
		{
			name:   "nokia_prefix_v4_agg",
			vendor: format.VendorNokia,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "NOKIA_PFX"},
		},
		{
			name:   "nokia_eacl_v6",
			vendor: format.VendorNokia,
			res:    &format.Result{V6: v6Exact},
			opts:   &format.Options{Generation: format.GenEACL, Name: "NOKIA_V6", IPv6: true},
		},
		{
			name:   "nokia_eacl_empty",
			vendor: format.VendorNokia,
			res:    &format.Result{V4: radix.NewTree(false)},
			opts:   &format.Options{Generation: format.GenEACL, Name: "NOKIA_EMPTY"},
		},
		{
			name:   "nokia_aspath_peer_65535",
			vendor: format.VendorNokia,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "NOKIA_AS", ASNumber: 65535, ASWidth: 3},
		},
		{
			name:   "nokia_oaspath_commit",
			vendor: format.VendorNokia,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenOASPath, Name: "NOKIA_OAS", ASNumber: 100, ASWidth: 3},
		},
		{
			name:   "nokia_oaspath_legacy_omit_commit",
			vendor: format.VendorNokia,
			res:    &format.Result{ASNs: buildASNSet(100, 200)},
			opts: &format.Options{
				Generation:             format.GenOASPath,
				Name:                   "NOKIA_OAS",
				ASNumber:               100,
				NokiaOASPathOmitCommit: true,
			},
		},

		// Nokia SR OS MD-CLI
		{
			name:   "nokiamd_prefix_v4_agg",
			vendor: format.VendorNokiaMD,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "MD_PFX"},
		},
		{
			name:   "nokiamd_eacl_v6_empty",
			vendor: format.VendorNokiaMD,
			res:    &format.Result{V6: radix.NewTree(true)},
			opts:   &format.Options{Generation: format.GenEACL, Name: "MD_V6", IPv6: true},
		},
		{
			name:   "nokiamd_eacl_v4",
			vendor: format.VendorNokiaMD,
			res:    &format.Result{V4: v4Exact},
			opts:   &format.Options{Generation: format.GenEACL, Name: "MD_V4"},
		},
		{
			name:   "nokiamd_aspath_zero",
			vendor: format.VendorNokiaMD,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "MD_AS", ASNumber: 0, ASWidth: 3},
		},
		{
			name:   "nokiamd_oaspath",
			vendor: format.VendorNokiaMD,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenOASPath, Name: "MD_OAS", ASNumber: 100, ASWidth: 3},
		},

		// Huawei VRP
		{
			name:   "huawei_prefix_v4_agg",
			vendor: format.VendorHuawei,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "HW_PFX"},
		},
		{
			name:   "huawei_prefix_v6_empty",
			vendor: format.VendorHuawei,
			res:    &format.Result{V6: radix.NewTree(true)},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "HW_V6", IPv6: true},
		},
		{
			name:   "huawei_aspath_zero_single",
			vendor: format.VendorHuawei,
			res:    &format.Result{ASNs: buildASNSet(20597)},
			opts:   &format.Options{Generation: format.GenASPath, Name: "HW_ZERO", ASNumber: 0},
		},
		{
			name:   "huawei_aspath_peer_65535",
			vendor: format.VendorHuawei,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "HW_IN", ASNumber: 65535, ASWidth: 3},
		},
		{
			name:   "huawei_oaspath",
			vendor: format.VendorHuawei,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenOASPath, Name: "HW_OUT", ASNumber: 100, ASWidth: 3},
		},

		// Arista EOS
		{
			name:   "arista_prefix_v4_agg",
			vendor: format.VendorArista,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "AR_PL"},
		},
		{
			name:   "arista_eacl_v4_agg",
			vendor: format.VendorArista,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenEACL, Name: "AR_ACL"},
		},
		{
			name:   "arista_aspath_peer",
			vendor: format.VendorArista,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "AR_IN", ASNumber: 100},
		},
		{
			name:   "arista_aspath_zero",
			vendor: format.VendorArista,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "AR_IN"},
		},
		{
			name:   "arista_oaspath",
			vendor: format.VendorArista,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenOASPath, Name: "AR_OUT", ASNumber: 100},
		},
		// Huawei XPL
		{
			name:   "huaweixpl_prefix_v6_agg",
			vendor: format.VendorHuaweiXPL,
			res:    &format.Result{V6: v6Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "XPL6", IPv6: true},
		},
		{
			name:   "huaweixpl_aspath_zero",
			vendor: format.VendorHuaweiXPL,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "XPL_IN"},
		},
		{
			name:   "huaweixpl_aspath_peer_absent_bgpq4",
			vendor: format.VendorHuaweiXPL,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASPath, Name: "XPL_IN", ASNumber: 999, Bgpq4Format: true},
		},
		{
			name:   "huaweixpl_oaspath",
			vendor: format.VendorHuaweiXPL,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenOASPath, Name: "XPL_OUT", ASNumber: 100},
		},
		// MikroTik RouterOS
		{
			name:   "mikrotik6_prefix_v4_agg",
			vendor: format.VendorMikroTik6,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "MT6"},
		},
		{
			name:   "mikrotik7_prefix_v6_agg",
			vendor: format.VendorMikroTik7,
			res:    &format.Result{V6: v6Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "MT7", IPv6: true},
		},
		// Nokia SR Linux
		{
			name:   "nokiasrl_prefix_v6_agg",
			vendor: format.VendorNokiaSRL,
			res:    &format.Result{V6: v6Agg},
			opts:   &format.Options{Generation: format.GenPrefixList, Name: "SRL6", IPv6: true},
		},
		{
			name:   "nokiasrl_eacl_v4_agg",
			vendor: format.VendorNokiaSRL,
			res:    &format.Result{V4: v4Agg},
			opts:   &format.Options{Generation: format.GenEACL, Name: "SRL_ACL"},
		},
		// AS-sets
		{
			name:   "bird_asset",
			vendor: format.VendorBIRD,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASSet, Name: "BIRD_SET"},
		},
		{
			name:   "json_asset",
			vendor: format.VendorJSON,
			res:    &format.Result{ASNs: asnsBasic},
			opts:   &format.Options{Generation: format.GenASSet, Name: "JSON_SET"},
		},
		// Custom Format (-F)
		{
			name:   "custom_format_all_specifiers",
			vendor: format.VendorFormat,
			res:    &format.Result{V4: v4Exact, V6: v6Exact},
			opts: &format.Options{
				Generation:   format.GenPrefixList,
				Name:         "CUSTOM",
				MixedAF:      true,
				CustomFormat: `%N\t%n/%l (%r) mask=%m inv=%i %%\n`,
			},
		},
		{
			name:   "custom_format_short_no_trailing_nl",
			vendor: format.VendorFormat,
			res:    &format.Result{V4: v4Exact},
			opts: &format.Options{
				Generation:   format.GenPrefixList,
				CustomFormat: "%n/%l; ",
			},
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			spec, ok := reg.Lookup(test.vendor)
			if !ok {
				t.Fatalf("vendor %q not registered", test.vendor)
			}

			var buf bytes.Buffer
			if err := spec.Formatter.Format(context.Background(), &buf, test.res, test.opts); err != nil {
				t.Fatalf("Format failed: %v", err)
			}

			got := buf.String()
			assertGolden(t, test.name, got)

			if test.vendor == format.VendorJSON && !json.Valid(buf.Bytes()) {
				t.Errorf("JSON output is not valid RFC 8259 JSON:\n%s", got)
			}
		})
	}
}

func TestBIRDEmptyAndUnlimitedWidth(t *testing.T) {

	t.Parallel()

	reg := format.DefaultRegistry()
	bird, _ := reg.Lookup(format.VendorBIRD)

	var buf bytes.Buffer
	if err := bird.Formatter.Format(context.Background(), &buf, &format.Result{V4: radix.NewTree(false)}, &format.Options{
		Generation: format.GenPrefixList,
		Name:       "EMPTY",
	}); err != nil {
		t.Fatalf("BIRD empty prefix-list failed: %v", err)
	}

	if buf.Len() != 0 {
		t.Fatalf("expected 0 bytes for empty BIRD prefix-list, got %q", buf.String())
	}

	if err := bird.Formatter.Format(context.Background(), &buf, &format.Result{ASNs: asn.NewSet()}, &format.Options{
		Generation: format.GenASSet,
		Name:       "EMPTY_AS",
	}); err != nil {
		t.Fatalf("BIRD empty as-set failed: %v", err)
	}

	if buf.Len() != 0 {
		t.Fatalf("expected 0 bytes for empty BIRD as-set, got %q", buf.String())
	}

	// Explicit unlimited width (-W 0 via ASWidth: 0, ASWidthSet: true).
	cisco, _ := reg.Lookup(format.VendorCisco)
	if err := cisco.Formatter.Format(context.Background(), &buf, &format.Result{ASNs: buildASNSet(1, 2, 3, 4, 5, 6)}, &format.Options{
		Generation: format.GenASPath,
		Name:       "UNLIM",
		ASNumber:   100,
		ASWidth:    0,
		ASWidthSet: true,
	}); err != nil {
		t.Fatalf("Cisco unlimited width failed: %v", err)
	}

	wantLine := "ip as-path access-list UNLIM permit ^100(_[0-9]+)*_(1|2|3|4|5|6)$"
	if !strings.Contains(buf.String(), wantLine) {
		t.Fatalf("expected single unlimited line %q, got:\n%s", wantLine, buf.String())
	}
}

func TestCustomFormatErrorsAndShortPatterns(t *testing.T) {

	t.Parallel()

	badPatterns := []string{
		"%",
		"%n%",
		"%z",
		`\`,
		`%n\`,
		strings.Repeat("x", 4097),
	}

	for _, pat := range badPatterns {
		if _, err := format.CompileCustom(pat); !errors.Is(err, format.ErrInvalidFormat) {
			t.Errorf("CompileCustom(%q) err = %v, want ErrInvalidFormat", pat, err)
		}
	}

	// Empty and 1-char format strings (C bgpq3 had strlen(format-2) UB here).
	res := &format.Result{V4: buildV4Tree(t, false, "192.0.2.0/24")}
	for _, pat := range []string{"", "x", `\x`, `\\`, "%n"} {
		custom, err := format.CompileCustom(pat)
		if err != nil {
			t.Fatalf("CompileCustom(%q) unexpected err: %v", pat, err)
		}

		var buf bytes.Buffer
		if err := custom.Format(context.Background(), &buf, res, &format.Options{}); err != nil {
			t.Fatalf("Format(%q) unexpected err: %v", pat, err)
		}

		if !strings.HasSuffix(buf.String(), "\n") {
			t.Errorf("Format(%q) = %q, expected trailing newline", pat, buf.String())
		}
	}

	// Unsupported generation mode on Custom.
	cf, _ := format.CompileCustom("%n/%l\n")
	if err := cf.Format(context.Background(), &bytes.Buffer{}, res, &format.Options{Generation: format.GenASPath}); !errors.Is(err, format.ErrUnsupportedGeneration) {
		t.Fatalf("expected ErrUnsupportedGeneration, got %v", err)
	}

	if err := cf.Format(context.Background(), &bytes.Buffer{}, nil, nil); !errors.Is(err, format.ErrNilResult) {
		t.Fatalf("expected ErrNilResult, got %v", err)
	}
}

func TestUnescapeMatch(t *testing.T) {

	t.Parallel()

	got, err := format.UnescapeMatch(`community foo;\n\tprotocol bgp\r\\end`)
	if err != nil {
		t.Fatalf("UnescapeMatch failed: %v", err)
	}

	want := "community foo;\n\tprotocol bgp\r\\end"
	if got != want {
		t.Fatalf("UnescapeMatch = %q, want %q", got, want)
	}

	plain, err := format.UnescapeMatch("community blackhole")
	if err != nil || plain != "community blackhole" {
		t.Fatalf("plain UnescapeMatch = %q, %v", plain, err)
	}

	for _, bad := range []string{`foo\`, `foo\xbar`} {
		if _, err := format.UnescapeMatch(bad); !errors.Is(err, format.ErrInvalidMatchEscape) {
			t.Errorf("UnescapeMatch(%q) err = %v, want ErrInvalidMatchEscape", bad, err)
		}
	}
}

func TestTemplateFormatterAndDirLoader(t *testing.T) {

	t.Parallel()

	dir := t.TempDir()
	tmplSrc := `name={{ .Name }} gen={{ .Generation }}
{{- range .Entries }}
prefix {{ ip .Prefix }}/{{ bits .Prefix }} mask={{ mask .Prefix }} inv={{ invMask .Prefix }}
{{- end }}
{{- range ranges .ASNs }}
asrange {{ . }} ({{ asdot .First }}..{{ asplain .Last }})
{{- end }}
`
	tmplPath := filepath.Join(dir, "arista.tmpl")
	if err := os.WriteFile(tmplPath, []byte(tmplSrc), 0o600); err != nil {
		t.Fatalf("write template: %v", err)
	}

	// Non-template file and subdirectory should be ignored by LoadTemplateDir.
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte("ignore me"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}

	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o750); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}

	specs, err := format.LoadTemplateDir(dir)
	if err != nil {
		t.Fatalf("LoadTemplateDir failed: %v", err)
	}

	if len(specs) != 1 || specs[0].Vendor != format.Vendor("template:arista") {
		t.Fatalf("specs = %+v, want 1 template:arista", specs)
	}

	reg := format.DefaultRegistry().Clone()
	if regErr := reg.Register(&specs[0]); regErr != nil {
		t.Fatalf("Register template plugin failed: %v", regErr)
	}

	res := &format.Result{
		V4:   buildV4Tree(t, false, "192.0.2.0/24"),
		V6:   buildV6Tree(t, false, "2001:db8::/32"),
		ASNs: buildASNSet(100, 101, 102, 196618),
	}

	var buf bytes.Buffer
	if fmtErr := specs[0].Formatter.Format(context.Background(), &buf, res, &format.Options{
		Name:    "ARISTA_LIST",
		MixedAF: true,
	}); fmtErr != nil {
		t.Fatalf("template Format failed: %v", fmtErr)
	}

	got := buf.String()
	for _, wantSub := range []string{
		"name=ARISTA_LIST gen=prefix-list",
		"prefix 192.0.2.0/24 mask=255.255.255.0 inv=0.0.0.255",
		"prefix 2001:db8::/32 mask=ffff:ffff:: inv=::ffff:ffff:ffff:ffff:ffff:ffff",
		"asrange 100-102 (100..102)",
		"asrange 196618 (3.10..196618)",
	} {
		if !strings.Contains(got, wantSub) {
			t.Errorf("template output missing %q:\n%s", wantSub, got)
		}
	}

	// Output limit guard.
	limited, err := format.NewTemplate("tiny", "{{ .Name }}_0123456789", 8)
	if err != nil {
		t.Fatalf("NewTemplate failed: %v", err)
	}

	if err := limited.Format(context.Background(), &bytes.Buffer{}, res, &format.Options{Name: "OVERFLOW"}); !errors.Is(err, format.ErrOutputLimitExceeded) {
		t.Fatalf("expected ErrOutputLimitExceeded, got %v", err)
	}

	// Error paths for template loader.
	if _, err := format.NewTemplate("BAD NAME!", "{{ .Name }}", 0); !errors.Is(err, format.ErrInvalidTemplate) {
		t.Fatalf("expected ErrInvalidTemplate for bad name, got %v", err)
	}

	if _, err := format.NewTemplate("broken", "{{ .Unclosed", 0); !errors.Is(err, format.ErrInvalidTemplate) {
		t.Fatalf("expected ErrInvalidTemplate for syntax error, got %v", err)
	}

	if _, err := format.LoadTemplateFile(filepath.Join(dir, "README.txt")); !errors.Is(err, format.ErrInvalidTemplate) {
		t.Fatalf("expected ErrInvalidTemplate for non-.tmpl, got %v", err)
	}

	if _, err := format.LoadTemplateDir(filepath.Join(dir, "does-not-exist")); !errors.Is(err, format.ErrInvalidTemplate) {
		t.Fatalf("expected ErrInvalidTemplate for missing dir, got %v", err)
	}
}

func TestRegistryCapabilitiesAndErrors(t *testing.T) {

	t.Parallel()

	reg := format.DefaultRegistry()
	list := reg.List()
	if len(list) != 15 {
		t.Fatalf("DefaultRegistry has %d vendors, want 15", len(list))
	}

	// Verify sorted order and capability helpers.
	for i := 1; i < len(list); i++ {
		if list[i-1].Vendor >= list[i].Vendor {
			t.Fatalf("List() not strictly sorted: %q >= %q", list[i-1].Vendor, list[i].Vendor)
		}
	}

	juniper, ok := reg.Lookup(format.VendorJuniper)
	if !ok {
		t.Fatal("juniper not found")
	}

	if !juniper.SupportsGeneration(format.GenRouteFilterList) ||
		!juniper.SupportsGeneration(format.GenASList) ||
		juniper.DefaultASWidth(format.GenASSet) != 7 ||
		juniper.DefaultASWidth(format.GenASList) != 8 ||
		juniper.SupportsAggregationFor(format.GenPrefixList) ||
		!juniper.SupportsAggregationFor(format.GenEACL) ||
		!juniper.SupportsRefineFor(format.GenRouteFilterList) {
		t.Fatalf("unexpected Juniper VendorSpec capabilities: %+v", juniper)
	}

	if !format.GenPrefixList.IsPrefixMode() || format.GenPrefixList.IsASNMode() ||
		!format.GenASPath.IsASNMode() || format.GenASPath.IsPrefixMode() {
		t.Fatal("Generation IsPrefixMode/IsASNMode mismatch")
	}

	// Register error cases and Clone isolation.
	cloned := reg.Clone()
	if err := cloned.Register(nil); !errors.Is(err, format.ErrUnsupportedVendor) {
		t.Fatalf("nil vendor err = %v, want ErrUnsupportedVendor", err)
	}

	if err := cloned.Register(&format.VendorSpec{}); !errors.Is(err, format.ErrUnsupportedVendor) {
		t.Fatalf("empty vendor err = %v, want ErrUnsupportedVendor", err)
	}

	if err := cloned.Register(&format.VendorSpec{Vendor: "custom"}); !errors.Is(err, format.ErrUnsupportedVendor) {
		t.Fatalf("nil formatter err = %v, want ErrUnsupportedVendor", err)
	}

	if err := cloned.Register(&juniper); !errors.Is(err, format.ErrDuplicateVendor) {
		t.Fatalf("duplicate vendor err = %v, want ErrDuplicateVendor", err)
	}

	customSpec := format.VendorSpec{
		Vendor:    "custom-test",
		Formatter: format.Func(func(context.Context, io.Writer, *format.Result, *format.Options) error { return nil }),
	}

	if err := cloned.Register(&customSpec); err != nil {
		t.Fatalf("Register custom failed: %v", err)
	}

	if _, existsInOrig := reg.Lookup("custom-test"); existsInOrig {
		t.Fatal("Clone() mutated original registry")
	}

	// Nil result and unsupported generation on every built-in vendor.
	for _, spec := range list {
		if err := spec.Formatter.Format(context.Background(), &bytes.Buffer{}, nil, nil); !errors.Is(err, format.ErrNilResult) {
			t.Errorf("%s nil result err = %v, want ErrNilResult", spec.Vendor, err)
		}

		if err := spec.Formatter.Format(context.Background(), &bytes.Buffer{}, &format.Result{}, &format.Options{
			Generation: format.Generation("bogus"),
		}); !errors.Is(err, format.ErrUnsupportedGeneration) {
			t.Errorf("%s bogus generation err = %v, want ErrUnsupportedGeneration", spec.Vendor, err)
		}
	}

	// Cisco EACL rejects IPv6.
	cisco, _ := reg.Lookup(format.VendorCisco)
	if err := cisco.Formatter.Format(context.Background(), &bytes.Buffer{}, &format.Result{}, &format.Options{
		Generation: format.GenEACL,
		IPv6:       true,
	}); !errors.Is(err, format.ErrUnsupportedGeneration) {
		t.Fatalf("Cisco IPv6 EACL err = %v, want ErrUnsupportedGeneration", err)
	}

	// Write error propagation and pre-buffered bufio.Writer path.
	wantErr := errors.New("broken pipe")
	if err := cisco.Formatter.Format(context.Background(), errFailingWriter{err: wantErr}, &format.Result{V4: buildV4Tree(t, false, "192.0.2.0/24")}, nil); !errors.Is(err, wantErr) {
		t.Fatalf("write error propagation got %v, want %v", err, wantErr)
	}

	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	if err := cisco.Formatter.Format(context.Background(), bw, &format.Result{V4: buildV4Tree(t, false, "192.0.2.0/24")}, nil); err != nil {
		t.Fatalf("bufio.Writer Format failed: %v", err)
	}

	if err := bw.Flush(); err != nil {
		t.Fatalf("bufio flush failed: %v", err)
	}

	if !strings.Contains(buf.String(), "192.0.2.0/24") {
		t.Fatalf("expected prefix in bufio output, got %q", buf.String())
	}
}

func TestCollapseASNRangesAndConcurrentStateless(t *testing.T) {

	t.Parallel()

	if got := format.CollapseASNRanges(nil); got != nil {
		t.Fatalf("nil seq got %v, want nil", got)
	}

	ranges := format.CollapseASNRanges(buildASNSet(10, 11, 12, 20, 30, 31).All())
	want := []string{"10-12", "20", "30-31"}
	got := make([]string, len(ranges))
	for i, r := range ranges {
		got[i] = r.String()
	}

	if !slices.Equal(got, want) {
		t.Fatalf("ranges = %v, want %v", got, want)
	}

	// Concurrent formatting across all 10 vendors under -race.
	reg := format.DefaultRegistry()
	res := &format.Result{
		V4:   buildV4Tree(t, true, "10.0.0.0/24", "10.0.1.0/24", "192.0.2.0/24"),
		V6:   buildV6Tree(t, true, "2001:db8::/32"),
		ASNs: buildASNSet(100, 101, 200, 196618),
	}

	var group sync.WaitGroup
	for _, spec := range reg.List() {
		for range 8 {
			group.Add(1)
			go func(vendorSpec format.VendorSpec) {

				defer group.Done()

				var buf bytes.Buffer
				opts := &format.Options{
					Generation:   format.GenPrefixList,
					Name:         "CONCURRENT",
					CustomFormat: "%n/%l\n",
				}

				if err := vendorSpec.Formatter.Format(context.Background(), &buf, res, opts); err != nil {
					t.Errorf("concurrent %s failed: %v", vendorSpec.Vendor, err)
				}
			}(spec)
		}
	}

	group.Wait()
}

type errFailingWriter struct {
	err error
}

func (writer errFailingWriter) Write([]byte) (int, error) {
	return 0, writer.err
}

func TestAdditionalFormatBranches(t *testing.T) {

	t.Parallel()

	reg := format.DefaultRegistry()

	// Exercise VendorSpec nil-map methods.
	emptySpec := format.VendorSpec{Vendor: "empty"}
	if emptySpec.DefaultASWidth(format.GenASPath) != 0 ||
		emptySpec.SupportsAggregationFor(format.GenPrefixList) ||
		emptySpec.SupportsRefineFor(format.GenPrefixList) {
		t.Fatal("expected zero/false defaults on empty VendorSpec")
	}

	// Cisco EACL with host + wildMask (e.g., 192.0.2.0/24 refined to /32) and IPv6 prefix-list non-empty.
	cisco, _ := reg.Lookup(format.VendorCisco)
	v4Refined := buildV4Tree(t, false, "192.0.2.0/24")
	v4Refined.Refine(32)
	var buf bytes.Buffer
	if err := cisco.Formatter.Format(context.Background(), &buf, &format.Result{V4: v4Refined}, &format.Options{
		Generation: format.GenEACL,
		Name:       "REFINE_ACL",
	}); err != nil {
		t.Fatalf("Cisco refined EACL failed: %v", err)
	}

	if !strings.Contains(buf.String(), "permit ip 192.0.2.0 0.0.0.255 255.255.255.0 0.0.0.255") {
		t.Fatalf("unexpected refined EACL:\n%s", buf.String())
	}

	buf.Reset()
	if err := cisco.Formatter.Format(context.Background(), &buf, &format.Result{V6: buildV6Tree(t, false, "2001:db8::/32")}, &format.Options{
		Generation: format.GenPrefixList,
		IPv6:       true,
	}); err != nil {
		t.Fatalf("Cisco v6 prefix-list failed: %v", err)
	}

	if !strings.Contains(buf.String(), "ipv6 prefix-list NN permit 2001:db8::/32") {
		t.Fatalf("unexpected Cisco v6 prefix-list:\n%s", buf.String())
	}

	// Cisco & Huawei empty OASPath, Huawei IPv6 non-empty, Nokia MD peer ASPath, Juniper wrap & empty v4 reject.
	buf.Reset()
	if err := cisco.Formatter.Format(context.Background(), &buf, &format.Result{ASNs: asn.NewSet()}, &format.Options{
		Generation: format.GenOASPath,
		ASNumber:   100,
	}); err != nil || !strings.Contains(buf.String(), "deny .*") {
		t.Fatalf("Cisco empty oaspath failed: %v %q", err, buf.String())
	}

	huawei, _ := reg.Lookup(format.VendorHuawei)
	buf.Reset()
	if err := huawei.Formatter.Format(context.Background(), &buf, &format.Result{V6: buildV6Tree(t, false, "2001:db8::/32")}, &format.Options{
		Generation: format.GenPrefixList,
		IPv6:       true,
	}); err != nil || !strings.Contains(buf.String(), "ip ipv6-prefix NN permit 2001:db8:: 32") {
		t.Fatalf("Huawei v6 prefix-list failed: %v %q", err, buf.String())
	}

	buf.Reset()
	if err := huawei.Formatter.Format(context.Background(), &buf, &format.Result{ASNs: asn.NewSet()}, &format.Options{
		Generation: format.GenOASPath,
		ASNumber:   100,
	}); err != nil || !strings.Contains(buf.String(), "deny .*") {
		t.Fatalf("Huawei empty oaspath failed: %v %q", err, buf.String())
	}

	nokiaMD, _ := reg.Lookup(format.VendorNokiaMD)
	buf.Reset()
	if err := nokiaMD.Formatter.Format(context.Background(), &buf, &format.Result{ASNs: buildASNSet(100, 200, 300)}, &format.Options{
		Generation: format.GenASPath,
		ASNumber:   100,
		ASWidth:    2,
	}); err != nil || !strings.Contains(buf.String(), `expression "100+"`) || !strings.Contains(buf.String(), `expression "100.*[200 300]"`) {
		t.Fatalf("Nokia MD peer aspath failed: %v %q", err, buf.String())
	}

	juniper, _ := reg.Lookup(format.VendorJuniper)
	buf.Reset()
	if err := juniper.Formatter.Format(context.Background(), &buf, &format.Result{V4: radix.NewTree(false)}, &format.Options{
		Generation: format.GenEACL,
	}); err != nil || !strings.Contains(buf.String(), "route-filter 0.0.0.0/0 orlonger reject;") {
		t.Fatalf("Juniper empty v4 eacl failed: %v %q", err, buf.String())
	}

	// Juniper AS-list wrapping immediately after closing a range (width=2: 100-102 takes 2 slots -> wraps before 200).
	buf.Reset()
	if err := juniper.Formatter.Format(context.Background(), &buf, &format.Result{ASNs: buildASNSet(100, 101, 102, 200, 201)}, &format.Options{
		Generation: format.GenASSet,
		ASWidth:    2,
	}); err != nil || !strings.Contains(buf.String(), "a0000 members [ 100-102 ];") || !strings.Contains(buf.String(), "a0001 members [ 200-201 ];") {
		t.Fatalf("Juniper range wrap failed: %v\n%s", err, buf.String())
	}

	// Juniper AS-path wrapping across multiple lines.
	buf.Reset()
	if err := juniper.Formatter.Format(context.Background(), &buf, &format.Result{ASNs: buildASNSet(10, 20, 30)}, &format.Options{
		Generation: format.GenASPath,
		ASNumber:   0,
		ASWidth:    2,
	}); err != nil || !strings.Contains(buf.String(), `a0 "^.*(10|20)$"`) || !strings.Contains(buf.String(), `a1 "^.*(30)$"`) {
		t.Fatalf("Juniper multi-line aspath failed: %v\n%s", err, buf.String())
	}

	// Template nil result, IPv6-only data, empty stem, missing file.
	tmpl, err := format.NewTemplate("v6only", "{{ range .Entries }}{{ ip .Prefix }}\n{{ end }}", 0)
	if err != nil {
		t.Fatalf("NewTemplate failed: %v", err)
	}

	if err := tmpl.Format(context.Background(), &buf, nil, nil); !errors.Is(err, format.ErrNilResult) {
		t.Fatalf("Template nil result err = %v, want ErrNilResult", err)
	}

	buf.Reset()
	if err := tmpl.Format(context.Background(), &buf, &format.Result{V6: buildV6Tree(t, false, "2001:db8::/32")}, &format.Options{IPv6: true}); err != nil || buf.String() != "2001:db8::\n" {
		t.Fatalf("Template v6only = %q, err = %v", buf.String(), err)
	}

	if _, err := format.NewTemplate("", "{{ .Name }}", 0); !errors.Is(err, format.ErrInvalidTemplate) {
		t.Fatalf("empty template stem err = %v, want ErrInvalidTemplate", err)
	}

	if _, err := format.LoadTemplateFile(filepath.Join(t.TempDir(), "missing.tmpl")); !errors.Is(err, format.ErrInvalidTemplate) {
		t.Fatalf("missing template file err = %v, want ErrInvalidTemplate", err)
	}

	if _, err := format.LoadTemplateFile(filepath.Join(t.TempDir(), "BAD.tmpl")); !errors.Is(err, format.ErrInvalidTemplate) {
		t.Fatalf("uppercase template file err = %v, want ErrInvalidTemplate", err)
	}
}
