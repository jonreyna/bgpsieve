package oracle_test

import (
	"encoding/json"
	"slices"
	"testing"
)

//nolint:tagliatelle // bgpq3/bgpq4 JSON format mandates kebab-case greater-equal and less-equal keys.
type consumerPrefixEntry struct {
	Prefix       string `json:"prefix"`
	Exact        bool   `json:"exact"`
	GreaterEqual int    `json:"greater-equal"`
	LessEqual    int    `json:"less-equal"`
}

// TestConsumerHarnesses verifies exact CLI invocations and JSON output schemas
// used by ARouteServer, Peering Manager, IXP Manager, and the bgpq4 manual.
func TestConsumerHarnesses(t *testing.T) {

	t.Parallel()

	goBin := buildGoCLI(t)
	goBgpq3 := buildGoCLISymlink(t, goBin, "bgpq3")
	goBgpq4 := buildGoCLISymlink(t, goBin, "bgpq4")
	srv := setupOracleServer(t)

	t.Run("arouteserver_bgpq3_and_bgpq4", func(t *testing.T) {

		t.Parallel()

		// ARouteServer bgpq3 ASN list: -h <host> -S <sources> -3 -j -f 1 -l asn_list <asset>
		out, stderr, code := runCLI(t, goBgpq3, []string{
			"-h", srv.Addr(), "-3", "-j", "-f", "1", "-l", "asn_list", "AS-32BIT",
		}, nil)
		if code != 0 {
			t.Fatalf("ARouteServer bgpq3 ASNs failed (code %d): %s", code, stderr)
		}

		var asnDoc map[string][]uint32
		if err := json.Unmarshal([]byte(out), &asnDoc); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, out)
		}

		if !slices.Contains(asnDoc["asn_list"], 196618) || slices.Contains(asnDoc["asn_list"], 23456) {
			t.Fatalf("unexpected ARouteServer bgpq3 asn_list: %v", asnDoc["asn_list"])
		}

		// ARouteServer bgpq4 ASN list omits -3 (32-bit ASNs always enabled).
		out4, stderr4, code4 := runCLI(t, goBgpq4, []string{
			"-h", srv.Addr(), "-j", "-f", "1", "-l", "asn_list", "AS-32BIT",
		}, nil)
		if code4 != 0 {
			t.Fatalf("ARouteServer bgpq4 ASNs failed (code %d): %s", code4, stderr4)
		}

		var asnDoc4 map[string][]uint32
		if err := json.Unmarshal([]byte(out4), &asnDoc4); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, out4)
		}

		if !slices.Equal(asnDoc["asn_list"], asnDoc4["asn_list"]) {
			t.Fatalf("ARouteServer bgpq3 vs bgpq4 asn_list mismatch: %v vs %v", asnDoc["asn_list"], asnDoc4["asn_list"])
		}

		// ARouteServer IPv4 and IPv6 aggregated prefix lists: -4/-6 -A -j -l prefix_list <asset>.
		for _, family := range []string{"-4", "-6"} {
			pOut, pErr, pCode := runCLI(t, goBgpq4, []string{
				"-h", srv.Addr(), family, "-A", "-j", "-l", "prefix_list", "AS-BASIC",
			}, nil)
			if pCode != 0 {
				t.Fatalf("ARouteServer %s prefixes failed (code %d): %s", family, pCode, pErr)
			}

			var pDoc map[string][]consumerPrefixEntry
			if err := json.Unmarshal([]byte(pOut), &pDoc); err != nil {
				t.Fatalf("invalid prefix JSON: %v\n%s", err, pOut)
			}

			if len(pDoc["prefix_list"]) == 0 {
				t.Fatalf("expected non-empty ARouteServer %s prefix_list", family)
			}
		}
	})

	t.Run("peering_manager_bgpq4", func(t *testing.T) {

		t.Parallel()

		// Peering Manager requires basename "bgpq4" and invokes:
		// bgpq4 -h <host> -S <sources> -4/-6 -A -j -l prefix_list [SOURCE::]<asset>
		out, stderr, code := runCLI(t, goBgpq4, []string{
			"-h", srv.Addr(), "-S", "RADB", "-4", "-A", "-j", "-l", "prefix_list", "RIPE::AS-SRC",
		}, nil)
		if code != 0 {
			t.Fatalf("Peering Manager bgpq4 failed (code %d): %s", code, stderr)
		}

		var doc map[string][]consumerPrefixEntry
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("invalid Peering Manager JSON: %v\n%s", err, out)
		}

		entries := doc["prefix_list"]
		if len(entries) != 1 || entries[0].Prefix != "192.0.2.0/24" || entries[0].Exact || entries[0].GreaterEqual != 0 || entries[0].LessEqual != 25 {
			t.Fatalf("unexpected Peering Manager entries: %+v", entries)
		}
	})

	t.Run("ixp_manager_bgpq3_and_bgpq4", func(t *testing.T) {

		t.Parallel()

		// IXP Manager BgpqBase.php:
		//   prefixes: -h <host> -S <sources> [-6] -l pl -j -m <minSubnetSize> <asmacro>
		//   asns:     -h <host> -S <sources> -3j -l pl -f 999 <asmacro>
		for _, bin := range []struct {
			name string
			path string
		}{
			{"bgpq3", goBgpq3},
			{"bgpq4", goBgpq4},
		} {
			pOut, pErr, pCode := runCLI(t, bin.path, []string{
				"-h", srv.Addr(), "-l", "pl", "-j", "-m", "24", "AS-BASIC",
			}, nil)
			if pCode != 0 {
				t.Fatalf("IXP Manager %s v4 prefixes failed (code %d): %s", bin.name, pCode, pErr)
			}

			var pDoc map[string][]consumerPrefixEntry
			if err := json.Unmarshal([]byte(pOut), &pDoc); err != nil {
				t.Fatalf("IXP Manager %s invalid v4 JSON: %v", bin.name, err)
			}

			if len(pDoc["pl"]) == 0 {
				t.Fatalf("IXP Manager %s v4 pl empty", bin.name)
			}

			for _, entry := range pDoc["pl"] {
				if entry.Prefix == "192.0.2.0/25" || entry.Prefix == "198.51.100.0/26" {
					t.Errorf("IXP Manager %s -m 24 leaked longer prefix %s", bin.name, entry.Prefix)
				}
			}

			aOut, aErr, aCode := runCLI(t, bin.path, []string{
				"-h", srv.Addr(), "-3j", "-l", "pl", "-f", "999", "AS-32BIT",
			}, nil)
			if aCode != 0 {
				t.Fatalf("IXP Manager %s ASNs failed (code %d): %s", bin.name, aCode, aErr)
			}

			var aDoc map[string][]uint32
			if err := json.Unmarshal([]byte(aOut), &aDoc); err != nil {
				t.Fatalf("IXP Manager %s invalid ASN JSON: %v", bin.name, err)
			}

			if !slices.Contains(aDoc["pl"], 100) || !slices.Contains(aDoc["pl"], 196618) {
				t.Fatalf("IXP Manager %s unexpected pl ASNs: %v", bin.name, aDoc["pl"])
			}
		}
	})

	t.Run("bgpq4_manual_examples_match_c_oracle", func(t *testing.T) {

		t.Parallel()

		cBin := resolveBgpq4Binary(t, "BGPQ4_BIN", "bgpq4")
		examples := []oracleCase{
			{name: "manual_juniper_prefix_list", args: []string{"-Jl", "ELTEL", "AS-BASIC"}, useServer: true},
			{name: "manual_bird_prefix_list", args: []string{"-b", "-l", "CUST", "AS-BASIC"}, useServer: true},
			{name: "manual_openbgpd_prefix_list", args: []string{"-B", "-l", "CUST", "AS-BASIC"}, useServer: true},
			{name: "manual_arista_agg", args: []string{"-e", "-A", "-l", "ARISTA", "AS-BASIC"}, useServer: true},
			{name: "manual_mikrotik7_agg", args: []string{"-K7", "-A", "-l", "MT7", "AS-BASIC"}, useServer: true},
			{name: "manual_nokia_srl_agg", args: []string{"-n2", "-A", "-l", "SRL", "AS-BASIC"}, useServer: true},
			{name: "manual_huawei_xpl_agg", args: []string{"-u", "-A", "-l", "XPL", "AS-BASIC"}, useServer: true},
			{name: "manual_juniper_origin_as_list", args: []string{"-JH", "100", "-l", "ORIGIN", "AS-BASIC"}, useServer: true},
			{name: "manual_custom_format_agg", args: []string{"-AF", `%n/%l\n`, "AS-BASIC"}, useServer: true},
		}

		runBgpq4DiffMatrix(t, cBin, goBgpq4, srv, examples)
	})
}
