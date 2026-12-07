package format_test

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/radix"
)

func TestNoDeleteOptionAcrossVendors(t *testing.T) {

	t.Parallel()

	reg := format.DefaultRegistry()

	ipv4 := radix.NewTree(false)
	ipv4.Insert(netip.MustParsePrefix("192.0.2.0/24"))

	asns := asn.NewSet()
	asns.Add(100)
	asns.Add(200)

	res := &format.Result{V4: ipv4, ASNs: asns}

	cases := []struct {
		name           string
		vendor         format.Vendor
		gen            format.Generation
		asNum          asn.ASN
		forbiddenToken string
		requiredToken  string
	}{
		{
			name:           "cisco_prefix",
			vendor:         format.VendorCisco,
			gen:            format.GenPrefixList,
			forbiddenToken: "no ip prefix-list",
			requiredToken:  "ip prefix-list DEMO permit 192.0.2.0/24",
		},
		{
			name:           "cisco_eacl",
			vendor:         format.VendorCisco,
			gen:            format.GenEACL,
			forbiddenToken: "no ip access-list extended",
			requiredToken:  "ip access-list extended DEMO",
		},
		{
			name:           "cisco_aspath",
			vendor:         format.VendorCisco,
			gen:            format.GenASPath,
			asNum:          100,
			forbiddenToken: "no ip as-path access-list",
			requiredToken:  "ip as-path access-list DEMO permit",
		},
		{
			name:           "ciscoxr_prefix",
			vendor:         format.VendorCiscoXR,
			gen:            format.GenPrefixList,
			forbiddenToken: "no prefix-set",
			requiredToken:  "prefix-set DEMO\n",
		},
		{
			name:           "arista_prefix",
			vendor:         format.VendorArista,
			gen:            format.GenPrefixList,
			forbiddenToken: "no ip prefix-list",
			requiredToken:  "ip prefix-list DEMO\n   seq 1 permit 192.0.2.0/24",
		},
		{
			name:           "huawei_prefix",
			vendor:         format.VendorHuawei,
			gen:            format.GenPrefixList,
			forbiddenToken: "undo ip ip-prefix",
			requiredToken:  "ip ip-prefix DEMO permit 192.0.2.0 24",
		},
		{
			name:           "huawei_aspath",
			vendor:         format.VendorHuawei,
			gen:            format.GenASPath,
			asNum:          100,
			forbiddenToken: "undo ip as-path-filter",
			requiredToken:  "ip as-path-filter DEMO permit",
		},
		{
			name:           "huaweixpl_prefix",
			vendor:         format.VendorHuaweiXPL,
			gen:            format.GenPrefixList,
			forbiddenToken: "no xpl ip-prefix-list",
			requiredToken:  "xpl ip-prefix-list DEMO\n",
		},
		{
			name:           "juniper_prefix",
			vendor:         format.VendorJuniper,
			gen:            format.GenPrefixList,
			forbiddenToken: "replace:",
			requiredToken:  "policy-options {\n prefix-list DEMO {",
		},
		{
			name:           "juniper_eacl",
			vendor:         format.VendorJuniper,
			gen:            format.GenEACL,
			forbiddenToken: "replace:",
			requiredToken:  "policy-statement DEMO",
		},
		{
			name:           "juniper_route_filter_list",
			vendor:         format.VendorJuniper,
			gen:            format.GenRouteFilterList,
			forbiddenToken: "replace:",
			requiredToken:  "route-filter-list DEMO",
		},
		{
			name:           "juniper_aslist",
			vendor:         format.VendorJuniper,
			gen:            format.GenASList,
			asNum:          100,
			forbiddenToken: "replace:",
			requiredToken:  "as-list-group DEMO",
		},
		{
			name:           "nokia_prefix",
			vendor:         format.VendorNokia,
			gen:            format.GenPrefixList,
			forbiddenToken: "no prefix-list",
			requiredToken:  "prefix-list \"DEMO\"",
		},
		{
			name:           "nokia_md_prefix",
			vendor:         format.VendorNokiaMD,
			gen:            format.GenPrefixList,
			forbiddenToken: "delete prefix-list",
			requiredToken:  "prefix-list \"DEMO\" {",
		},
		{
			name:           "nokia_srl_prefix",
			vendor:         format.VendorNokiaSRL,
			gen:            format.GenPrefixList,
			forbiddenToken: "delete prefix-set",
			requiredToken:  "prefix-set \"DEMO\" {",
		},
		{
			name:           "nokia_srl_eacl",
			vendor:         format.VendorNokiaSRL,
			gen:            format.GenEACL,
			forbiddenToken: "delete ipv4-filter",
			requiredToken:  "ipv4-filter \"DEMO\" {",
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			spec, ok := reg.Lookup(test.vendor)
			if !ok {
				t.Fatalf("vendor %q not registered", test.vendor)
			}

			var withDel, withoutDel bytes.Buffer
			baseOpts := format.Options{
				Generation: test.gen,
				Name:       "DEMO",
				ASNumber:   test.asNum,
			}

			if err := spec.Formatter.Format(context.Background(), &withDel, res, &baseOpts); err != nil {
				t.Fatalf("Format(default) error: %v", err)
			}

			if !strings.Contains(withDel.String(), test.forbiddenToken) {
				t.Fatalf("default output missing expected delete token %q:\n%s", test.forbiddenToken, withDel.String())
			}

			noDelOpts := baseOpts
			noDelOpts.NoDelete = true
			if err := spec.Formatter.Format(context.Background(), &withoutDel, res, &noDelOpts); err != nil {
				t.Fatalf("Format(NoDelete) error: %v", err)
			}

			if strings.Contains(withoutDel.String(), test.forbiddenToken) {
				t.Errorf("NoDelete output still contains %q:\n%s", test.forbiddenToken, withoutDel.String())
			}

			if !strings.Contains(withoutDel.String(), test.requiredToken) {
				t.Errorf("NoDelete output missing %q:\n%s", test.requiredToken, withoutDel.String())
			}
		})
	}
}
