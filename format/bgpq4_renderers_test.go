package format_test

import (
	"bytes"
	"context"
	"net/netip"
	"testing"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/radix"
)

func buildTestPrefixResult(ipv4, ipv6 []string, aggregate bool) *format.Result {

	res := &format.Result{
		V4:   radix.IPv4Tree(),
		V6:   radix.IPv6Tree(),
		ASNs: asn.NewSet(),
	}

	for _, s := range ipv4 {
		res.V4.Insert(netip.MustParsePrefix(s))
	}

	for _, s := range ipv6 {
		res.V6.Insert(netip.MustParsePrefix(s))
	}

	if aggregate {
		res.V4.Aggregate()
		res.V6.Aggregate()
	}

	return res
}

func buildTestASNResult(asns ...asn.ASN) *format.Result {

	res := &format.Result{
		V4:   radix.IPv4Tree(),
		V6:   radix.IPv6Tree(),
		ASNs: asn.NewSet(),
	}

	for _, a := range asns {
		res.ASNs.Add(a)
	}

	return res
}

func TestBgpq4Renderers(t *testing.T) {

	t.Parallel()

	reg := format.DefaultRegistry()
	v4Exact := buildTestPrefixResult([]string{"192.0.2.0/24"}, nil, false)
	v4Agg := buildTestPrefixResult([]string{"192.0.2.0/25", "192.0.2.128/25", "198.51.100.0/24", "198.51.100.0/25", "198.51.100.128/25"}, nil, true)
	v6Exact := buildTestPrefixResult(nil, []string{"2001:db8::/32"}, false)
	emptyRes := buildTestPrefixResult(nil, nil, false)
	asnRes := buildTestASNResult(100, 200, 300, 400)

	tests := []struct {
		name   string
		vendor format.Vendor
		res    *format.Result
		opts   *format.Options
		want   string
	}{
		{
			name:   "arista_prefix_v4_exact",
			vendor: format.VendorArista,
			res:    v4Exact,
			opts:   &format.Options{Name: "PL"},
			want:   "no ip prefix-list PL\nip prefix-list PL\n   seq 1 permit 192.0.2.0/24\n",
		},
		{
			name:   "arista_prefix_v4_agg",
			vendor: format.VendorArista,
			res:    v4Agg,
			opts:   &format.Options{Name: "PL"},
			want:   "no ip prefix-list PL\nip prefix-list PL\n   seq 1 permit 192.0.2.0/24 ge 25 le 25\n   seq 2 permit 198.51.100.0/24 le 25\n",
		},
		{
			name:   "arista_prefix_v6_empty",
			vendor: format.VendorArista,
			res:    emptyRes,
			opts:   &format.Options{Name: "PL6", IPv6: true},
			want:   "no ipv6 prefix-list PL6\n! generated prefix-list PL6 is empty\nipv6 prefix-list PL6\n   seq 1 deny ::/0\n",
		},
		{
			name:   "mikrotik6_v4_agg",
			vendor: format.VendorMikroTik6,
			res:    v4Agg,
			opts:   &format.Options{Name: "MT"},
			want: "/routing filter add action=accept chain=\"MT-V4\" prefix=192.0.2.0/24 prefix-length=25-25\n" +
				"/routing filter add action=accept chain=\"MT-V4\" prefix=198.51.100.0/24 prefix-length=24-25\n",
		},
		{
			name:   "mikrotik6_v6_exact",
			vendor: format.VendorMikroTik6,
			res:    v6Exact,
			opts:   &format.Options{Name: "MT", IPv6: true},
			want:   "/routing filter add action=accept chain=\"MT-V6\" prefix=2001:db8::/32\n",
		},
		{
			name:   "mikrotik7_v4_agg",
			vendor: format.VendorMikroTik7,
			res:    v4Agg,
			opts:   &format.Options{Name: "MT7"},
			want: "/routing filter rule add chain=\"MT7-V4\" rule=\"if (dst in 192.0.2.0/24 && dst-len in 25-25) {accept}\"\n" +
				"/routing filter rule add chain=\"MT7-V4\" rule=\"if (dst in 198.51.100.0/24 && dst-len in 24-25) {accept}\"\n",
		},
		{
			name:   "mikrotik7_empty",
			vendor: format.VendorMikroTik7,
			res:    emptyRes,
			opts:   &format.Options{Name: "EMP"},
			want:   "# generated prefix-list EMP is empty\n",
		},
		{
			name:   "nokia_srl_prefix_v4_agg",
			vendor: format.VendorNokiaSRL,
			res:    v4Agg,
			opts:   &format.Options{Name: "SRL"},
			want: "/routing-policy\ndelete prefix-set \"SRL\"\nprefix-set \"SRL\" {\n" +
				"    prefix 192.0.2.0/24 mask-length-range 25..25 { }\n" +
				"    prefix 198.51.100.0/24 mask-length-range 24..25 { }\n}\n",
		},
		{
			name:   "nokia_srl_eacl_v4",
			vendor: format.VendorNokiaSRL,
			res:    v4Exact,
			opts:   &format.Options{Generation: format.GenEACL, Name: "ACL"},
			want: "/acl \ndelete ipv4-filter \"ACL\"\nipv4-filter \"ACL\" {\n" +
				" entry 10 {\n  action { accept { } }\n  match { source-ip { prefix 192.0.2.0/24 } } }\n}\n",
		},
		{
			name:   "nokia_srl_eacl_v6_empty",
			vendor: format.VendorNokiaSRL,
			res:    emptyRes,
			opts:   &format.Options{Generation: format.GenEACL, Name: "ACL6", IPv6: true},
			want:   "/acl \ndelete ipv6-filter \"ACL6\"\nipv6-filter \"ACL6\" {\n# generated ipv6-filter 'ACL6' is empty\n}\n",
		},
		{
			name:   "huawei_xpl_prefix_v4_agg",
			vendor: format.VendorHuaweiXPL,
			res:    v4Agg,
			opts:   &format.Options{Name: "XPL"},
			want: "no xpl ip-prefix-list XPL\nxpl ip-prefix-list XPL\n" +
				"  192.0.2.0 24 ge 25 le 25,\n  198.51.100.0 24 le 25\nend-list\n",
		},
		{
			name:   "huawei_xpl_aspath",
			vendor: format.VendorHuaweiXPL,
			res:    asnRes,
			opts:   &format.Options{Generation: format.GenASPath, Name: "ASP", ASNumber: 100, ASWidth: 2},
			want: "xpl as-path-list ASP\n  regular ^100(_100)*$,\n" +
				"  regular ^100(_[0-9]+)*_(200|300)$,\n  regular ^100(_[0-9]+)*_(400)$\nend-list\n",
		},
		{
			name:   "huawei_xpl_aspath_peer_absent",
			vendor: format.VendorHuaweiXPL,
			res:    asnRes,
			opts:   &format.Options{Generation: format.GenASPath, Name: "ASP", ASNumber: 999, ASWidth: 2},
			want: "xpl as-path-list ASP\n  regular ^999(_[0-9]+)*_(100|200)$,\n" +
				"  regular ^999(_[0-9]+)*_(300|400)$\nend-list\n",
		},
		{
			// bgpq4 1.17 leaves a comma after the list name.
			name:   "huawei_xpl_aspath_peer_absent_bgpq4",
			vendor: format.VendorHuaweiXPL,
			res:    asnRes,
			opts:   &format.Options{Generation: format.GenASPath, Name: "ASP", ASNumber: 999, ASWidth: 2, Compat: format.CompatBgpq4},
			want: "xpl as-path-list ASP,\n  regular ^999(_[0-9]+)*_(100|200)$,\n" +
				"  regular ^999(_[0-9]+)*_(300|400)$\nend-list\n",
		},
		{
			name:   "huawei_xpl_aspath_zero",
			vendor: format.VendorHuaweiXPL,
			res:    asnRes,
			opts:   &format.Options{Generation: format.GenASPath, Name: "ASP", ASWidth: 2},
			want:   "xpl as-path-list ASP\n  regular ^.*_(100|200)$,\n  regular ^.*_(300|400)$\nend-list\n",
		},
		{
			name:   "arista_aspath_zero",
			vendor: format.VendorArista,
			res:    asnRes,
			opts:   &format.Options{Generation: format.GenASPath, Name: "AP"},
			want:   "no ip as-path access-list AP\nip as-path access-list AP permit ^([0-9]+_)*(100|200|300|400)$\n",
		},
		{
			name:   "huawei_xpl_oaspath",
			vendor: format.VendorHuaweiXPL,
			res:    asnRes,
			opts:   &format.Options{Generation: format.GenOASPath, Name: "OASP", ASNumber: 100, ASWidth: 2},
			want: "xpl as-path-list OASP\n  regular ^(_100)*$,\n" +
				"  regular ^(_[0-9]+)*_(200|300)$,\n  regular ^(_[0-9]+)*_(400)$\nend-list\n",
		},
		{
			name:   "juniper_origin_aslist",
			vendor: format.VendorJuniper,
			res:    asnRes,
			opts:   &format.Options{Generation: format.GenASList, Name: "ORIG", ASNumber: 100, ASWidth: 2},
			want: "policy-options {\nreplace:\n as-list-group ORIG {\n" +
				"  as-list a0 members 100;\n  as-list a1 members [ 200 300 ];\n  as-list a2 members [ 400 ];\n }\n}\n",
		},
		{
			name:   "custom_format_agg_bounds",
			vendor: format.VendorFormat,
			res:    v4Agg,
			opts:   &format.Options{CustomFormat: `%n/%l,%a,%A\n`},
			want:   "192.0.2.0/24,25,25\n198.51.100.0/24,24,25\n",
		},
		{
			name:   "custom_format_exact_bounds",
			vendor: format.VendorFormat,
			res:    v4Exact,
			opts:   &format.Options{CustomFormat: `%n/%l,%a,%A\n`},
			want:   "192.0.2.0/24,24,24\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			spec, ok := reg.Lookup(test.vendor)
			if !ok {
				t.Fatalf("vendor %q not registered", test.vendor)
			}

			var buf bytes.Buffer
			if err := spec.Formatter.Format(context.Background(), &buf, test.res, test.opts); err != nil {
				t.Fatalf("Format(%s) error: %v", test.vendor, err)
			}

			if buf.String() != test.want {
				t.Fatalf("output mismatch:\n--- got ---\n%q\n--- want ---\n%q", buf.String(), test.want)
			}
		})
	}
}
