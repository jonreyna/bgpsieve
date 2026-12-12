package oracle_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func resolveBgpq4Binary(t *testing.T, envVar, defaultName string) string {

	t.Helper()

	if envBin := os.Getenv(envVar); envBin != "" {
		if _, err := os.Stat(envBin); err == nil {
			return envBin
		}

		t.Fatalf("%s=%q does not exist", envVar, envBin)
	}

	fallback := filepath.Join("..", "..", ".cache", "bin", defaultName)
	if abs, err := filepath.Abs(fallback); err == nil {
		if _, statErr := os.Stat(abs); statErr == nil {
			return abs
		}
	}

	t.Skipf("%s not set and .cache/bin/%s not built; run `make test-diff`", envVar, defaultName)
	return ""
}

func buildGoCLISymlink(t *testing.T, binPath, linkName string) string {

	t.Helper()

	linkPath := filepath.Join(t.TempDir(), linkName)
	if err := os.Symlink(binPath, linkPath); err != nil {
		t.Fatalf("symlink %s -> %s: %v", linkPath, binPath, err)
	}

	return linkPath
}

func bgpq4CoreCases() []oracleCase {

	return []oracleCase{
		// Cisco IOS & IOS XR.
		{name: "cisco_prefix_basic", args: []string{"AS-BASIC"}, useServer: true},
		{name: "cisco_prefix_agg_seq", args: []string{"-As", "-l", "CUST", "AS-BASIC"}, useServer: true},
		{name: "cisco_prefix_v6_agg", args: []string{"-6A", "-l", "V6", "AS-BASIC"}, useServer: true},
		{name: "cisco_eacl_agg", args: []string{"-AE", "-l", "EACL", "AS-BASIC"}, useServer: true},
		{name: "cisco_aspath", args: []string{"-f", "100", "-l", "AS100", "AS-BASIC"}, useServer: true},
		{name: "cisco_oaspath", args: []string{"-G", "100", "-l", "AS100", "AS-BASIC"}, useServer: true},
		{name: "cisco_empty", args: []string{"-l", "EMPTY", "AS-EMPTY"}, useServer: true},
		{name: "ciscoxr_prefix_agg", args: []string{"-XA", "-l", "XR", "AS-BASIC"}, useServer: true},
		{name: "ciscoxr_aspath_absent_peer", args: []string{"-Xf", "999", "-l", "XRAS", "AS-BASIC"}, useServer: true},
		{name: "ciscoxr_oaspath", args: []string{"-XG", "100", "-l", "XROAS", "AS-BASIC"}, useServer: true},

		// Arista EOS (-e).
		{name: "arista_prefix_basic", args: []string{"-e", "-l", "ARISTA", "AS-BASIC"}, useServer: true},
		{name: "arista_prefix_agg", args: []string{"-Ae", "-l", "ARISTA", "AS-BASIC"}, useServer: true},
		{name: "arista_prefix_v6_agg", args: []string{"-6Ae", "-l", "ARISTA6", "AS-BASIC"}, useServer: true},
		{name: "arista_prefix_refine", args: []string{"-Ae", "-r", "22", "-R", "24", "-l", "ARISTA", "AS-BASIC"}, useServer: true},
		{name: "equal_bounds", args: []string{"-r", "24", "-R", "24", "192.0.2.0/24"}},
		{name: "arista_eacl", args: []string{"-eE", "-l", "AEACL", "AS-BASIC"}, useServer: true},
		{name: "arista_empty", args: []string{"-e", "-l", "AEMPTY", "AS-EMPTY"}, useServer: true},

		// MikroTik RouterOS v6 (-K) and v7 (-K7).
		{name: "mikrotik6_prefix_basic", args: []string{"-K", "-l", "MT6", "AS-BASIC"}, useServer: true},
		{name: "mikrotik6_prefix_agg", args: []string{"-AK", "-l", "MT6", "AS-BASIC"}, useServer: true},
		{name: "mikrotik6_prefix_v6", args: []string{"-6AK", "-l", "MT6", "AS-BASIC"}, useServer: true},
		{name: "mikrotik6_empty", args: []string{"-K", "-l", "MT6E", "AS-EMPTY"}, useServer: true},
		{name: "mikrotik7_prefix_basic", args: []string{"-K7", "-l", "MT7", "AS-BASIC"}, useServer: true},
		{name: "mikrotik7_prefix_agg", args: []string{"-AK7", "-l", "MT7", "AS-BASIC"}, useServer: true},
		{name: "mikrotik7_prefix_v6", args: []string{"-6AK7", "-l", "MT7", "AS-BASIC"}, useServer: true},
		{name: "mikrotik7_empty", args: []string{"-K7", "-l", "MT7E", "AS-EMPTY"}, useServer: true},

		// Nokia SR OS classic (-N), MD-CLI (-n), and SR Linux (-n2).
		{name: "nokia_classic_prefix_agg", args: []string{"-NA", "-l", "NOK", "AS-BASIC"}, useServer: true},
		{name: "nokia_md_prefix_agg", args: []string{"-nA", "-l", "NOKMD", "AS-BASIC"}, useServer: true},
		{name: "nokia_srl_prefix_basic", args: []string{"-n2", "-l", "SRL", "AS-BASIC"}, useServer: true},
		{name: "nokia_srl_prefix_agg", args: []string{"-An2", "-l", "SRL", "AS-BASIC"}, useServer: true},
		{name: "nokia_srl_prefix_v6_agg", args: []string{"-6An2", "-l", "SRL6", "AS-BASIC"}, useServer: true},
		{name: "nokia_srl_acl_v4", args: []string{"-n2E", "-l", "SRLACL", "AS-BASIC"}, useServer: true},
		{name: "nokia_srl_acl_v6", args: []string{"-6n2E", "-l", "SRLACL6", "AS-BASIC"}, useServer: true},
		{name: "nokia_srl_acl_empty", args: []string{"-n2E", "-l", "SRLE", "AS-EMPTY"}, useServer: true},

		// Huawei VRP (-U) and Huawei XPL (-u).
		{name: "huawei_prefix_agg", args: []string{"-UA", "-l", "HW", "AS-BASIC"}, useServer: true},
		{name: "huaweixpl_prefix_basic", args: []string{"-u", "-l", "XPL", "AS-BASIC"}, useServer: true},
		{name: "huaweixpl_aspath_peer_absent", args: []string{"-u", "-f", "999", "-W", "2", "AS-BASIC"}, useServer: true},
		{name: "huaweixpl_prefix_agg", args: []string{"-Au", "-l", "XPL", "AS-BASIC"}, useServer: true},
		{name: "huaweixpl_prefix_v6_agg", args: []string{"-6Au", "-l", "XPL6", "AS-BASIC"}, useServer: true},
		{name: "huaweixpl_aspath", args: []string{"-uf", "100", "-l", "XPLAS", "AS-BASIC"}, useServer: true},
		{name: "huaweixpl_oaspath", args: []string{"-uG", "100", "-l", "XPLOAS", "AS-BASIC"}, useServer: true},

		// Juniper (-J), including origin as-list (-H <asn>).
		{name: "juniper_prefix_list", args: []string{"-J", "-l", "JPL", "AS-BASIC"}, useServer: true},
		{name: "juniper_eacl_match", args: []string{"-AJE", "-l", "POL/TERM", "-M", "community blackhole", "AS-BASIC"}, useServer: true},
		{name: "juniper_route_filter_list", args: []string{"-AJz", "-l", "RFL", "AS-BASIC"}, useServer: true},
		{name: "juniper_aspath", args: []string{"-Jf", "100", "-l", "JAP", "AS-BASIC"}, useServer: true},
		{name: "juniper_origin_as_list_H", args: []string{"-JH", "100", "-l", "JOL", "AS-BASIC"}, useServer: true},
		{name: "juniper_origin_as_list_H_width", args: []string{"-JH", "100", "-W", "2", "-l", "JOL2", "AS-RANGES"}, useServer: true},
		{name: "juniper_origin_as_list_H_empty", args: []string{"-JH", "100", "-l", "JOLE", "AS-EMPTY"}, useServer: true},

		// BIRD (-b), OpenBGPD (-B), JSON (-j), and Custom (-F).
		{name: "bird_prefix_agg", args: []string{"-bA", "-l", "BIRD", "AS-BASIC"}, useServer: true},
		{name: "bird_asset_t", args: []string{"-bt", "-l", "BIRDAS", "AS-BASIC"}, useServer: true},
		{name: "openbgpd_prefix_agg", args: []string{"-BA", "-l", "OBGP", "AS-BASIC"}, useServer: true},
		{name: "openbgpd_eacl_agg", args: []string{"-BAE", "-l", "OBGPS", "AS-BASIC"}, useServer: true},
		{name: "openbgpd_asset_t", args: []string{"-Bt", "-l", "OBGPAS", "AS-BASIC"}, useServer: true},
		{name: "openbgpd_empty_a", args: []string{"-B", "-a", "65534", "-l", "OBGPE", "AS-EMPTY"}, useServer: true},
		{name: "json_prefix_agg", args: []string{"-jA", "-l", "pl", "AS-BASIC"}, useServer: true, jsonEqual: true},
		{name: "json_asset_t", args: []string{"-jt", "-l", "asns", "AS-BASIC"}, useServer: true, jsonEqual: true},
		{name: "json_aspath_3_noop", args: []string{"-3j", "-f", "100", "-l", "asns", "AS-32BIT"}, useServer: true, jsonEqual: true},
		{name: "custom_format_with_A", args: []string{"-AF", `%n/%l (%a..%A)\n`, "AS-BASIC"}, useServer: true},

		// Special ASNs (-p includes AS23456 in bgpq4), EXCEPT, depth (-L), sources, validate (-w).
		{name: "special_asns_p_includes_23456", args: []string{"-jp", "-f", "100", "-l", "asns", "AS-32BIT"}, useServer: true, jsonEqual: true},
		{name: "except_stoplist_prefix", args: []string{"-A", "AS-TOP", "EXCEPT", "AS-STOP"}, useServer: true},
		{name: "except_stoplist_aspath", args: []string{"-jf", "100", "-l", "asns", "AS-TOP", "EXCEPT", "AS-STOP"}, useServer: true, jsonEqual: true},
		{name: "depth_limit_L1", args: []string{"-jf", "100", "-L", "1", "-l", "asns", "AS-TOP"}, useServer: true, jsonEqual: true},
		{name: "source_pin_ripe", args: []string{"-S", "RADB", "RIPE::AS-SRC"}, useServer: true},
		{name: "validate_asns_w", args: []string{"-jw", "-f", "100", "-l", "asns", "AS-VALIDATE"}, useServer: true, jsonEqual: true},
		{name: "sequential_T", args: []string{"-T", "-A", "AS-BASIC"}, useServer: true},
		{name: "route_set_v4", args: []string{"-A", "RS-MIXED"}, useServer: true},
		{name: "route_set_v6", args: []string{"-6A", "RS-V6"}, useServer: true},

		// Error-exit parity in bgpq4 mode.
		{name: "err_standalone_2", args: []string{"-2", "192.0.2.0/24"}, expectFail: true},
		{name: "err_standalone_7", args: []string{"-7", "192.0.2.0/24"}, expectFail: true},
		{name: "err_K_then_2", args: []string{"-K", "-2", "192.0.2.0/24"}, expectFail: true},
		{name: "err_n_then_7", args: []string{"-n", "-7", "192.0.2.0/24"}, expectFail: true},
		{name: "err_nK7", args: []string{"-nK7", "192.0.2.0/24"}, expectFail: true},
		{name: "err_D_removed", args: []string{"-D", "AS100"}, expectFail: true},
		{name: "err_I_removed", args: []string{"-I", "127.0.0.1", "192.0.2.0/24"}, expectFail: true},
		{name: "err_P_removed", args: []string{"-P", "192.0.2.0/24"}, expectFail: true},
		{name: "err_x_removed", args: []string{"-x", "192.0.2.0/24"}, expectFail: true},
		{name: "err_t_with_J", args: []string{"-t", "-J", "AS100"}, expectFail: true},
		{name: "err_f_zero", args: []string{"-f", "0", "AS100"}, expectFail: true},
		{name: "err_H_zero", args: []string{"-J", "-H", "0", "AS100"}, expectFail: true},
		{name: "err_arista_eacl_v6", args: []string{"-eE6", "2001:db8::/32"}, expectFail: true},
		// Arista -ef fails in C bgpq4 but works in bgpsieve: deviation BGPQ4-2,
		// verified in deviations_test.go.
	}
}

func runBgpq4DiffMatrix(t *testing.T, cBin, goBgpq4Bin string, srv *irrdtest.Server, cases []oracleCase) {

	t.Helper()

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			args := test.args
			if test.useServer {
				args = append([]string{"-h", srv.Addr()}, args...)
			}

			cOut, cErr, cCode := runCLI(t, cBin, args, test.env)
			goOut, goErr, goCode := runCLI(t, goBgpq4Bin, args, test.env)

			if test.expectFail {
				if cCode == 0 || goCode == 0 {
					t.Fatalf("expected non-zero exit from both bgpq4 and bgpsieve: cCode=%d goCode=%d\ncErr=%q\ngoErr=%q",
						cCode, goCode, cErr, goErr)
				}

				return
			}

			if cCode != 0 {
				t.Fatalf("C bgpq4 failed (code %d): %s", cCode, cErr)
			}

			if goCode != 0 {
				t.Fatalf("Go bgpsieve (bgpq4 mode) failed (code %d): %s", goCode, goErr)
			}

			if test.jsonEqual {
				assertJSONSemanticallyEqual(t, cOut, goOut)
				return
			}

			if goOut != cOut {
				t.Fatalf("output mismatch for args %v:\n--- C bgpq4 ---\n%s--- Go bgpsieve (bgpq4) ---\n%s", args, cOut, goOut)
			}
		})
	}
}

func TestBgpq4OracleDifferentialSuite(t *testing.T) {

	t.Parallel()

	cBin := resolveBgpq4Binary(t, "BGPQ4_BIN", "bgpq4")
	goBin := buildGoCLI(t)
	goBgpq4 := buildGoCLISymlink(t, goBin, "bgpq4")

	t.Run("irrd4_aquery_and_exclude_enabled", func(t *testing.T) {
		t.Parallel()
		srv := setupOracleServer(t)
		runBgpq4DiffMatrix(t, cBin, goBgpq4, srv, bgpq4CoreCases())
	})

	t.Run("legacy_irrd_no_aquery_no_exclude", func(t *testing.T) {

		t.Parallel()
		srv := setupOracleServer(t)
		srv.SetFaults(irrdtest.FaultConfig{DisableAQuery: true, DisableEQuery: true})
		runBgpq4DiffMatrix(t, cBin, goBgpq4, srv, []oracleCase{
			{name: "cisco_prefix_fallback", args: []string{"-A", "AS-BASIC"}, useServer: true},
			{name: "arista_prefix_fallback", args: []string{"-Ae", "AS-BASIC"}, useServer: true},
			{name: "mikrotik7_prefix_fallback", args: []string{"-AK7", "AS-BASIC"}, useServer: true},
			{name: "nokia_srl_prefix_fallback", args: []string{"-An2", "AS-BASIC"}, useServer: true},
			{name: "except_bfs_fallback", args: []string{"-A", "AS-TOP", "EXCEPT", "AS-STOP"}, useServer: true},
		})
	})
}

// TestBgpq4v112Oracle compares bgpsieve in bgpq4 mode against Debian stable's
// bgpq4 1.12 on shared commands and asserts the five documented 1.12 -> 1.17
// upstream fixes where bgpsieve intentionally matches 1.17.
func TestBgpq4v112Oracle(t *testing.T) {

	t.Parallel()

	c112 := resolveBgpq4Binary(t, "BGPQ4_112_BIN", "bgpq4-1.12")
	goBin := buildGoCLI(t)
	goBgpq4 := buildGoCLISymlink(t, goBin, "bgpq4")
	srv := setupOracleServer(t)

	// Cases identical between bgpq4 1.12 and 1.17.
	sharedCases := []oracleCase{
		{name: "cisco_prefix_agg", args: []string{"-A", "AS-BASIC"}, useServer: true},
		{name: "juniper_eacl", args: []string{"-AJE", "AS-BASIC"}, useServer: true},
		{name: "bird_prefix_agg", args: []string{"-bA", "AS-BASIC"}, useServer: true},
		{name: "openbgpd_prefix_agg", args: []string{"-BA", "AS-BASIC"}, useServer: true},
		{name: "json_prefix_agg", args: []string{"-jA", "-l", "pl", "AS-BASIC"}, useServer: true, jsonEqual: true},
		{name: "mikrotik6_agg", args: []string{"-AK", "AS-BASIC"}, useServer: true},
		{name: "mikrotik7_exact", args: []string{"-K7", "192.0.2.0/24"}, useServer: false},
		{name: "nokia_srl_agg", args: []string{"-An2", "AS-BASIC"}, useServer: true},
		{name: "huaweixpl_agg", args: []string{"-Au", "AS-BASIC"}, useServer: true},
		{name: "juniper_origin_as_list_H", args: []string{"-JH", "100", "AS-BASIC"}, useServer: true},
	}

	runBgpq4DiffMatrix(t, c112, goBgpq4, srv, sharedCases)

	// Documented 1.12 -> 1.17 fixes: verify bgpsieve matches 1.17 behavior.
	t.Run("v112_vs_v117_documented_fixes", func(t *testing.T) {

		t.Parallel()

		// 1. Arista -e indent: 1.17 uses 3 spaces ("   seq 1"), 1.12 used 4 spaces.
		goOut, _, goCode := runCLI(t, goBgpq4, []string{"-e", "192.0.2.0/24"}, nil)
		cOut, _, _ := runCLI(t, c112, []string{"-e", "192.0.2.0/24"}, nil)
		if goCode != 0 || !strings.Contains(goOut, "\n   seq 1 permit 192.0.2.0/24\n") {
			t.Errorf("Arista 1.17 3-space indent missing: code=%d out=%q", goCode, goOut)
		}

		if !strings.Contains(cOut, "\n    seq 1 permit") {
			t.Logf("note: bgpq4 1.12 Arista output: %q", cOut)
		}

		// 2. MikroTik v7 -AK7: 1.17 uses single space before rule=, 1.12 had double space.
		goOut, _, goCode = runCLI(t, goBgpq4, []string{"-AK7", "192.0.2.0/25", "192.0.2.128/25", "192.0.2.0/24"}, nil)
		if goCode != 0 || strings.Contains(goOut, "  rule=") || !strings.Contains(goOut, `" rule="if (dst in `) {
			t.Errorf("MikroTik v7 1.17 single space before rule= failed: code=%d out=%q", goCode, goOut)
		}

		// 3. Cisco IOS XR -Xf absent peer ASN: 1.17 fixes stray leading comma.
		goOut, _, goCode = runCLI(t, goBgpq4, []string{"-h", srv.Addr(), "-Xf", "999", "AS-BASIC"}, nil)
		if goCode != 0 || strings.Contains(goOut, "as-path-set NN,") {
			t.Errorf("Cisco XR 1.17 stray comma fix failed: code=%d out=%q", goCode, goOut)
		}

		// 4. -e -E -6 rejected in 1.17 (allowed/broken in 1.12).
		_, _, goCode = runCLI(t, goBgpq4, []string{"-eE6", "2001:db8::/32"}, nil)
		if goCode == 0 {
			t.Error("expected -eE6 to fail in bgpq4 1.17 mode")
		}
	})
}
