package oracle_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

type oracleCase struct {
	name       string
	args       []string
	env        []string
	useServer  bool
	jsonEqual  bool
	expectFail bool
}

func resolveCBinary(t *testing.T) string {

	t.Helper()

	if envBin := os.Getenv("BGPQ3_BIN"); envBin != "" {
		if _, err := os.Stat(envBin); err == nil {
			return envBin
		}

		t.Fatalf("BGPQ3_BIN=%q does not exist", envBin)
	}

	fallback := filepath.Join("..", "..", ".cache", "bin", "bgpq3")
	if abs, err := filepath.Abs(fallback); err == nil {
		if _, statErr := os.Stat(abs); statErr == nil {
			return abs
		}
	}

	t.Skip("BGPQ3_BIN not set and .cache/bin/bgpq3 not built; run `make test-diff`")
	return ""
}

func buildGoCLI(t *testing.T) string {

	t.Helper()

	binPath := filepath.Join(t.TempDir(), "bgpsieve")
	cmd := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, "../../cmd/bgpsieve")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/bgpsieve failed: %v\n%s", err, string(out))
	}

	return binPath
}

func setupOracleServer(t *testing.T) *irrdtest.Server {

	t.Helper()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	// Rich fixture dataset exercising AS-SETs, nested depth, cycles, stoplists,
	// multi-source shadowing, 32-bit/special/23456 ASNs, ROUTE-SETs, ranges, and -w.
	srv.SetFixture("", "!iAS-BASIC,1", "AS100", "AS200", "AS300", "AS400", "AS500", "ANY")
	srv.SetFixture("", "!iAS-RANGES,1", "AS100", "AS101", "AS102", "AS105", "AS200", "AS201", "AS300", "AS400", "AS500")
	srv.SetFixture("", "!iAS-32BIT,1", "AS100", "AS196618", "AS23456", "AS64512", "AS64496")
	srv.SetFixture("", "!iAS-VALIDATE,1", "AS100", "AS200", "AS300", "AS999")
	srv.SetFixture("", "!iAS-EMPTY,1")
	srv.SetFixture("", "!iAS-EMPTY")

	// Multi-level hierarchy for -L depth & EXCEPT tests.
	srv.SetFixture("", "!iAS-TOP", "AS100", "AS-MID", "AS-STOP", "AS200", "ANY")
	srv.SetFixture("", "!iAS-MID", "AS300", "AS-LEAF")
	srv.SetFixture("", "!iAS-LEAF", "AS400")
	srv.SetFixture("", "!iAS-STOP", "AS500")

	// Circular AS-SET graph.
	srv.SetFixture("", "!iAS-CYC-A", "AS100", "AS-CYC-B")
	srv.SetFixture("", "!iAS-CYC-B", "AS200", "AS-CYC-A")

	// Sub-AS sets & ROUTE-SETs.
	srv.SetFixture("", "!iAS100:AS-CUST,1", "AS100", "AS200")
	srv.SetFixture("", "!iRS-MIXED,1", "192.0.2.0/24", "198.51.100.0/24^25-26", "2001:db8::/32")
	srv.SetFixture("", "!iRS-MIXED-V6RANGE,1", "192.0.2.0/24", "2001:db8:2::/48^49-49")
	srv.SetFixture("", "!iRS-V6,1", "2001:db8::/32", "2001:db8:2::/48^49-49")
	srv.SetFixture("", "!iAS100:RS-NETS,1", "203.0.113.0/24")

	// Multi-source fixtures.
	srv.SetFixture("RIPE", "!iAS-SRC,1", "AS100")
	srv.SetFixture("RIPE", "!iAS-SRC", "AS100")
	srv.SetFixture("RADB", "!iAS-SRC,1", "AS200")
	srv.SetFixture("RADB", "!iAS-SRC", "AS200")
	srv.SetFixture("RIPE", "!gas100", "81.9.0.0/22", "81.9.0.0/24", "81.9.1.0/24")
	srv.SetFixture("RADB", "!gas100", "192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25")
	srv.SetFixture("RIPE", "!gas200", "198.51.100.0/24")
	srv.SetFixture("RADB", "!gas200", "203.0.113.0/24")

	// Default-source routes.
	srv.SetFixture("", "!gas100", "81.9.0.0/22", "81.9.0.0/24", "81.9.1.0/24", "192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25")
	srv.SetFixture("", "!gas200", "198.51.100.0/24", "198.51.100.0/26")
	srv.SetFixture("", "!gas300", "203.0.113.0/24")
	srv.SetFixture("", "!gas400", "198.18.0.0/24")
	srv.SetFixture("", "!gas500", "198.19.0.0/24")
	srv.SetFixture("", "!gas196618", "198.18.1.0/24")
	srv.SetFixture("", "!gas23456", "198.18.2.0/24")
	srv.SetFixture("", "!gas64512", "198.18.3.0/24")

	srv.SetFixture("", "!6as100", "2001:db8::/32", "2001:db8::/33", "2001:db8:8000::/33")
	srv.SetFixture("", "!6as200", "2001:db8:1::/48", "2001:db8:1::/49")
	srv.SetFixture("", "!6as300") // returns 'C' (empty)
	srv.SetFixture("", "!6as400", "2001:db8:4::/48")
	srv.SetFixture("", "!6as196618", "2001:db8:32::/48")

	return srv
}

func runCLI(t *testing.T, bin string, args, extraEnv []string) (string, string, int) {

	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), extraEnv...)

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}

	return outBuf.String(), errBuf.String(), code
}

func buildDifferentialCases() []oracleCase {

	v4Pfx := []string{"10.0.0.0/22", "10.0.0.0/24", "10.0.1.0/24", "192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25"}
	v6Pfx := []string{"2001:db8::/32", "2001:db8::/33", "2001:db8:8000::/33", "2001:db8:1::/48"}
	mixedPfx := slices.Concat(v4Pfx, v6Pfx)
	with := func(flags []string, objs ...string) []string {

		out := make([]string, 0, len(flags)+len(objs))
		out = append(out, flags...)
		out = append(out, objs...)
		return out
	}

	cases := []oracleCase{
		// --- 1. Prefix-Lists (-P) across all 10 vendors ---
		{name: "cisco_p_v4_exact", args: with([]string{"-l", "ELTEL"}, v4Pfx...)},
		{name: "cisco_p_v4_agg", args: with([]string{"-Al", "ELTEL"}, v4Pfx...)},
		{name: "cisco_p_v4_agg_seq", args: with([]string{"-Asl", "ELTEL"}, v4Pfx...)},
		{name: "cisco_p_v4_hyper", args: with([]string{"-Hl", "ELTEL"}, v4Pfx...)},
		{name: "cisco_p_v4_refine_R", args: with([]string{"-R", "24", "-l", "ELTEL"}, v4Pfx...)},
		{name: "cisco_p_v4_refine_r", args: with([]string{"-r", "24", "-l", "ELTEL"}, v4Pfx...)},
		{name: "cisco_p_v4_refine_rR", args: with([]string{"-r", "24", "-R", "25", "-l", "ELTEL"}, v4Pfx...)},
		{name: "equal_bounds", args: []string{"-r", "24", "-R", "24", "192.0.2.0/24"}},
		{name: "cisco_p_v4_agg_rR", args: with([]string{"-Ar", "24", "-R", "26", "-l", "ELTEL"}, v4Pfx...)},
		{name: "cisco_p_v4_default_name", args: v4Pfx},
		{name: "cisco_p_v6_exact", args: with([]string{"-6l", "V6"}, v6Pfx...)},
		{name: "cisco_p_v6_agg", args: with([]string{"-6Al", "V6"}, v6Pfx...)},
		{name: "cisco_p_v6_hyper", args: with([]string{"-6Hl", "V6"}, v6Pfx...)},
		{name: "cisco_p_v6_refine", args: with([]string{"-6r", "33", "-R", "48", "-l", "V6"}, v6Pfx...)},
		{name: "cisco_p_v4_empty", args: []string{"-l", "EMP", "AS-EMPTY"}, useServer: true},
		{name: "cisco_p_v4_empty_seq", args: []string{"-sl", "EMP", "AS-EMPTY"}, useServer: true},
		{name: "cisco_p_v6_empty", args: []string{"-6l", "EMP6", "AS-EMPTY"}, useServer: true},
		{name: "cisco_p_v6_empty_seq", args: []string{"-6sl", "EMP6", "AS-EMPTY"}, useServer: true},

		{name: "ciscoxr_p_v4_exact", args: with([]string{"-Xl", "XR"}, v4Pfx...)},
		{name: "ciscoxr_p_v4_agg", args: with([]string{"-AXl", "XR"}, v4Pfx...)},
		{name: "ciscoxr_p_v4_hyper", args: with([]string{"-HXl", "XR"}, v4Pfx...)},
		{name: "ciscoxr_p_v4_refine", args: with([]string{"-Xr", "24", "-R", "25", "-l", "XR"}, v4Pfx...)},
		{name: "ciscoxr_p_v6_agg", args: with([]string{"-6AXl", "XR6"}, v6Pfx...)},
		{name: "ciscoxr_p_v4_empty", args: []string{"-Xl", "EMP", "AS-EMPTY"}, useServer: true},

		{name: "juniper_p_v4_exact", args: with([]string{"-Jl", "JUN"}, v4Pfx...)},
		{name: "juniper_p_v4_hyper", args: with([]string{"-HJl", "JUN"}, v4Pfx...)},
		{name: "juniper_p_v6_exact", args: with([]string{"-6Jl", "JUN6"}, v6Pfx...)},
		{name: "juniper_p_mixed", args: with([]string{"-xJl", "JUNX"}, mixedPfx...)},
		{name: "juniper_p_mixed_hyper", args: with([]string{"-xHJl", "JUNXH"}, mixedPfx...)},
		{name: "juniper_p_empty", args: []string{"-Jl", "EMP", "AS-EMPTY"}, useServer: true},

		{name: "json_p_v4_exact", args: with([]string{"-jl", "JS"}, v4Pfx...), jsonEqual: true},
		{name: "json_p_v4_agg", args: with([]string{"-Ajl", "JS"}, v4Pfx...), jsonEqual: true},
		{name: "json_p_v4_hyper", args: with([]string{"-Hjl", "JS"}, v4Pfx...), jsonEqual: true},
		{name: "json_p_v4_refine", args: with([]string{"-jr", "24", "-R", "25", "-l", "JS"}, v4Pfx...), jsonEqual: true},
		{name: "json_p_v6_agg", args: with([]string{"-6Ajl", "JS6"}, v6Pfx...), jsonEqual: true},
		{name: "json_p_mixed_agg", args: with([]string{"-xAjl", "JSX"}, mixedPfx...), jsonEqual: true},
		{name: "json_p_empty", args: []string{"-jl", "EMP", "AS-EMPTY"}, useServer: true, jsonEqual: true},

		{name: "bird_p_v4_exact", args: with([]string{"-bl", "BIRD"}, v4Pfx...)},
		{name: "bird_p_v4_agg", args: with([]string{"-Abl", "BIRD"}, v4Pfx...)},
		{name: "bird_p_v4_hyper", args: with([]string{"-Hbl", "BIRD"}, v4Pfx...)},
		{name: "bird_p_v4_refine", args: with([]string{"-br", "24", "-R", "25", "-l", "BIRD"}, v4Pfx...)},
		{name: "bird_p_v6_agg", args: with([]string{"-6Abl", "BIRD6"}, v6Pfx...)},
		{name: "bird_p_empty", args: []string{"-bl", "EMP", "AS-EMPTY"}, useServer: true},

		{name: "openbgpd_p_v4_default_name", args: with([]string{"-B"}, v4Pfx...)},
		{name: "openbgpd_p_v4_named_agg", args: with([]string{"-ABl", "OBGP"}, v4Pfx...)},
		{name: "openbgpd_p_v4_hyper", args: with([]string{"-HBl", "OBGP"}, v4Pfx...)},
		{name: "openbgpd_p_v4_refine", args: with([]string{"-Br", "24", "-R", "25", "-l", "OBGP"}, v4Pfx...)},
		{name: "openbgpd_p_v6_agg", args: with([]string{"-6ABl", "OBGP6"}, v6Pfx...)},
		{name: "openbgpd_p_empty_default", args: []string{"-B", "AS-EMPTY"}, useServer: true},
		{name: "openbgpd_p_empty_named", args: []string{"-Bl", "OBGP", "AS-EMPTY"}, useServer: true},
		{name: "openbgpd_p_empty_replace_asn", args: []string{"-Bl", "OBGP", "-a", "20597", "AS-EMPTY"}, useServer: true},

		{name: "nokia_p_v4_exact", args: with([]string{"-Nl", "NOK"}, v4Pfx...)},
		{name: "nokia_p_v4_agg", args: with([]string{"-ANl", "NOK"}, v4Pfx...)},
		{name: "nokia_p_v4_hyper", args: with([]string{"-HNl", "NOK"}, v4Pfx...)},
		{name: "nokia_p_v4_refine", args: with([]string{"-Nr", "24", "-R", "25", "-l", "NOK"}, v4Pfx...)},
		{name: "nokia_p_v6_agg", args: with([]string{"-6ANl", "NOK6"}, v6Pfx...)},
		{name: "nokia_p_empty", args: []string{"-Nl", "EMP", "AS-EMPTY"}, useServer: true},

		{name: "nokiamd_p_v4_exact", args: with([]string{"-nl", "MD"}, v4Pfx...)},
		{name: "nokiamd_p_v4_agg", args: with([]string{"-Anl", "MD"}, v4Pfx...)},
		{name: "nokiamd_p_v4_hyper", args: with([]string{"-Hnl", "MD"}, v4Pfx...)},
		{name: "nokiamd_p_v4_refine", args: with([]string{"-nr", "24", "-R", "25", "-l", "MD"}, v4Pfx...)},
		{name: "nokiamd_p_v6_agg", args: with([]string{"-6Anl", "MD6"}, v6Pfx...)},
		{name: "nokiamd_p_empty", args: []string{"-nl", "EMP", "AS-EMPTY"}, useServer: true},

		{name: "huawei_p_v4_exact", args: with([]string{"-Ul", "HW"}, v4Pfx...)},
		{name: "huawei_p_v4_agg", args: with([]string{"-AUl", "HW"}, v4Pfx...)},
		{name: "huawei_p_v4_hyper", args: with([]string{"-HUl", "HW"}, v4Pfx...)},
		{name: "huawei_p_v4_refine", args: with([]string{"-Ur", "24", "-R", "25", "-l", "HW"}, v4Pfx...)},
		{name: "huawei_p_v6_agg", args: with([]string{"-6AUl", "HW6"}, v6Pfx...)},
		{name: "huawei_p_v4_empty", args: []string{"-Ul", "EMP", "AS-EMPTY"}, useServer: true},
		{name: "huawei_p_v6_empty", args: []string{"-6Ul", "EMP6", "AS-EMPTY"}, useServer: true},

		{name: "format_custom_v4", args: with([]string{"-F", "%N %n/%l (%r) %m %i %%; ", "-l", "FMT"}, v4Pfx...)},
		{name: "format_custom_v6", args: with([]string{"-6F", "%n/%l %m %i; "}, v6Pfx...)},
		{name: "format_custom_mixed", args: with([]string{"-xF", "%n/%l; "}, mixedPfx...)},

		// --- 2. Extended ACL / Route-Filter / Route-Filter-List (-E, -z) ---
		{name: "cisco_eacl_v4_exact", args: with([]string{"-El", "ACL"}, v4Pfx...)},
		{name: "cisco_eacl_v4_agg", args: with([]string{"-AEl", "ACL"}, v4Pfx...)},
		{name: "cisco_eacl_v4_refine", args: with([]string{"-Er", "24", "-R", "26", "-l", "ACL"}, v4Pfx...)},
		{name: "cisco_eacl_v4_empty", args: []string{"-El", "EMP", "AS-EMPTY"}, useServer: true},

		{name: "juniper_eacl_plain", args: with([]string{"-JEl", "POL"}, v4Pfx...)},
		{name: "juniper_eacl_term_agg_match", args: with([]string{"-AJEl", "eltel/specifics", "-M", "community blackhole"}, v4Pfx...)},
		{name: "juniper_eacl_match_escapes", args: with([]string{"-JEl", "pol/t1", "-M", `community a;\n\tprotocol bgp`}, "192.0.2.0/24")},
		{name: "juniper_eacl_v6_agg", args: with([]string{"-6AJEl", "POL6"}, v6Pfx...)},
		{name: "juniper_eacl_mixed_agg", args: with([]string{"-xAJEl", "POLX"}, mixedPfx...)},
		{name: "juniper_eacl_empty_v4", args: []string{"-JEl", "EMP", "AS-EMPTY"}, useServer: true},
		{name: "juniper_eacl_empty_v6", args: []string{"-6JEl", "EMP6", "AS-EMPTY"}, useServer: true},
		{name: "juniper_eacl_empty_mixed", args: []string{"-xJEl", "EMPX", "AS-EMPTY"}, useServer: true},

		{name: "juniper_rflist_v4_exact", args: with([]string{"-Jzl", "RFL"}, v4Pfx...)},
		{name: "juniper_rflist_v4_agg", args: with([]string{"-AJzl", "RFL"}, v4Pfx...)},
		{name: "juniper_rflist_v6_agg", args: with([]string{"-6AJzl", "RFL6"}, v6Pfx...)},
		{name: "juniper_rflist_mixed_agg", args: with([]string{"-xAJzl", "RFLX"}, mixedPfx...)},
		{name: "juniper_rflist_empty_v4", args: []string{"-Jzl", "EMP", "AS-EMPTY"}, useServer: true},
		{name: "juniper_rflist_empty_v6", args: []string{"-6Jzl", "EMP6", "AS-EMPTY"}, useServer: true},
		{name: "juniper_rflist_empty_mixed", args: []string{"-xJzl", "EMPX", "AS-EMPTY"}, useServer: true},

		{name: "openbgpd_eacl_v4_agg", args: with([]string{"-ABEl", "OBGP_SET"}, v4Pfx...)},
		{name: "openbgpd_eacl_v6_agg", args: with([]string{"-6ABEl", "OBGP_SET6"}, v6Pfx...)},
		{name: "openbgpd_eacl_empty", args: []string{"-BEl", "EMP", "AS-EMPTY"}, useServer: true},

		{name: "nokia_eacl_v4", args: with([]string{"-NEl", "NOK_E"}, v4Pfx...)},
		{name: "nokia_eacl_v6", args: with([]string{"-6NEl", "NOK_E6"}, v6Pfx...)},
		{name: "nokia_eacl_empty_v4", args: []string{"-NEl", "EMP", "AS-EMPTY"}, useServer: true},
		{name: "nokia_eacl_empty_v6", args: []string{"-6NEl", "EMP6", "AS-EMPTY"}, useServer: true},

		{name: "nokiamd_eacl_v4", args: with([]string{"-nEl", "MD_E"}, v4Pfx...)},
		{name: "nokiamd_eacl_v6", args: with([]string{"-6nEl", "MD_E6"}, v6Pfx...)},
		{name: "nokiamd_eacl_empty_v4", args: []string{"-nEl", "EMP", "AS-EMPTY"}, useServer: true},
		{name: "nokiamd_eacl_empty_v6", args: []string{"-6nEl", "EMP6", "AS-EMPTY"}, useServer: true},

		// --- 3. AS-Path (-f), Outbound AS-Path (-G), AS-Set (-t) ---
		{name: "cisco_f_peer_in_set", args: []string{"-f", "100", "-l", "AS_IN", "AS-BASIC"}, useServer: true},
		{name: "cisco_f_peer_not_in_set", args: []string{"-f", "999", "-l", "AS_IN", "AS-BASIC"}, useServer: true},
		{name: "cisco_f_width_2", args: []string{"-f", "100", "-W", "2", "AS-BASIC"}, useServer: true},
		{name: "cisco_f_width_0_unlim", args: []string{"-f", "100", "-W", "0", "AS-BASIC"}, useServer: true},
		{name: "cisco_f_32bit_no3", args: []string{"-f", "100", "AS-32BIT"}, useServer: true},
		{name: "cisco_f_32bit_asdot", args: []string{"-3Df", "100", "AS-32BIT"}, useServer: true},
		{name: "cisco_f_empty", args: []string{"-f", "100", "AS-EMPTY"}, useServer: true},
		{name: "cisco_G_peer_in_set", args: []string{"-G", "100", "AS-BASIC"}, useServer: true},
		{name: "cisco_G_32bit_asdot", args: []string{"-3DG", "196618", "AS-32BIT"}, useServer: true},
		{name: "cisco_G_empty", args: []string{"-G", "100", "AS-EMPTY"}, useServer: true},

		{name: "ciscoxr_f_peer", args: []string{"-Xf", "100", "AS-BASIC"}, useServer: true},
		{name: "ciscoxr_f_zero", args: []string{"-Xf0", "AS-BASIC"}, useServer: true},
		{name: "ciscoxr_f_32bit", args: []string{"-X3f", "100", "-W", "2", "AS-32BIT"}, useServer: true},
		{name: "ciscoxr_f_empty", args: []string{"-Xf", "100", "AS-EMPTY"}, useServer: true},
		{name: "ciscoxr_G_peer", args: []string{"-XG", "100", "AS-BASIC"}, useServer: true},
		{name: "ciscoxr_G_empty", args: []string{"-XG", "100", "AS-EMPTY"}, useServer: true},

		{name: "juniper_f_peer", args: []string{"-Jf", "100", "AS-BASIC"}, useServer: true},
		{name: "juniper_f_then_a_override", args: []string{"-Jf", "100", "-a", "200", "AS100", "AS200"}, useServer: true},
		{name: "juniper_a_then_f_override", args: []string{"-a", "200", "-Jf", "100", "AS100", "AS200"}, useServer: true},
		{name: "juniper_f_zero", args: []string{"-Jf", "0", "AS-BASIC"}, useServer: true},
		{name: "juniper_f_bundled_3", args: []string{"-J3f", "100", "-W", "2", "AS-32BIT"}, useServer: true},
		{name: "juniper_f_empty", args: []string{"-Jf", "100", "AS-EMPTY"}, useServer: true},
		{name: "juniper_G_peer", args: []string{"-JG", "100", "AS-BASIC"}, useServer: true},
		{name: "juniper_G_empty", args: []string{"-JG", "100", "AS-EMPTY"}, useServer: true},
		{name: "juniper_t_ranges", args: []string{"-Jt", "-l", "JL", "AS-RANGES"}, useServer: true},
		{name: "juniper_t_ranges_w3", args: []string{"-Jt", "-W", "3", "AS-RANGES"}, useServer: true},
		{name: "juniper_t_32bit", args: []string{"-J3t", "AS-32BIT"}, useServer: true},
		{name: "juniper_t_empty_no_a", args: []string{"-Jt", "AS-EMPTY"}, useServer: true},
		{name: "juniper_t_empty_with_a", args: []string{"-Jt", "-a", "65534", "AS-EMPTY"}, useServer: true},

		{name: "json_f_basic", args: []string{"-jf", "100", "AS-BASIC"}, useServer: true, jsonEqual: true},
		{name: "json_t_ranges", args: []string{"-jt", "-W", "3", "AS-RANGES"}, useServer: true, jsonEqual: true},
		{name: "json_t_empty", args: []string{"-jt", "AS-EMPTY"}, useServer: true, jsonEqual: true},

		{name: "bird_f_basic", args: []string{"-bf", "100", "-W", "3", "AS-RANGES"}, useServer: true},
		{name: "bird_t_32bit", args: []string{"-b3t", "AS-32BIT"}, useServer: true},
		{name: "bird_t_empty", args: []string{"-bt", "AS-EMPTY"}, useServer: true},

		{name: "openbgpd_f_basic", args: []string{"-Bf", "100", "AS-32BIT"}, useServer: true},
		{name: "openbgpd_f_empty", args: []string{"-Bf", "100", "AS-EMPTY"}, useServer: true},
		{name: "openbgpd_G_basic", args: []string{"-BG", "100", "AS-BASIC"}, useServer: true},
		{name: "openbgpd_G_empty", args: []string{"-BG", "100", "AS-EMPTY"}, useServer: true},
		{name: "openbgpd_t_basic", args: []string{"-Bt", "-W", "3", "AS-BASIC"}, useServer: true},
		{name: "openbgpd_t_empty", args: []string{"-Bt", "AS-EMPTY"}, useServer: true},

		{name: "nokia_f_peer", args: []string{"-Nf", "100", "AS-BASIC"}, useServer: true},
		{name: "nokia_f_zero", args: []string{"-Nf", "0", "-W", "2", "AS-BASIC"}, useServer: true},
		{name: "nokia_f_empty", args: []string{"-Nf", "100", "AS-EMPTY"}, useServer: true},

		{name: "nokiamd_f_peer", args: []string{"-nf", "100", "AS-BASIC"}, useServer: true},
		{name: "nokiamd_f_zero", args: []string{"-nf", "0", "-W", "2", "AS-BASIC"}, useServer: true},
		{name: "nokiamd_G_peer", args: []string{"-nG", "100", "AS-BASIC"}, useServer: true},
		{name: "nokiamd_G_empty", args: []string{"-nG", "100", "AS-EMPTY"}, useServer: true},

		{name: "huawei_f_peer", args: []string{"-Uf", "100", "AS-BASIC"}, useServer: true},
		{name: "huawei_f_empty", args: []string{"-Uf", "100", "AS-EMPTY"}, useServer: true},
		{name: "huawei_G_peer", args: []string{"-UG", "100", "AS-BASIC"}, useServer: true},
		{name: "huawei_G_empty", args: []string{"-UG", "100", "AS-EMPTY"}, useServer: true},

		// --- 4. IRRd Expansion, Depth (-L), EXCEPT, Cycles, Sources (-S), -2/-p/-w/-T/-m ---
		{name: "expand_asset_prefixes_pipelined", args: []string{"-Al", "P", "AS-BASIC"}, useServer: true},
		{name: "expand_asset_prefixes_sequential", args: []string{"-ATl", "P", "AS-BASIC"}, useServer: true},
		{name: "expand_asset_maxlen_24", args: []string{"-m", "24", "AS-BASIC"}, useServer: true},
		{name: "expand_asset_v6_maxlen_48", args: []string{"-6m", "48", "AS-BASIC"}, useServer: true},
		{name: "expand_depth_L1", args: []string{"-L", "1", "-Jf", "0", "AS-TOP"}, useServer: true},
		{name: "expand_depth_L2", args: []string{"-L", "2", "-Jf", "0", "AS-TOP"}, useServer: true},
		{name: "expand_depth_L3", args: []string{"-L", "3", "-Jf", "0", "AS-TOP"}, useServer: true},
		{name: "expand_except_subset", args: []string{"-Jf", "0", "AS-TOP", "EXCEPT", "AS-STOP"}, useServer: true},
		{name: "expand_except_case_insensitive", args: []string{"-Jf", "0", "AS-TOP", "EXCEPT", "as-stop", "as200"}, useServer: true},
		{name: "expand_circular_sets", args: []string{"-Jf", "0", "AS-CYC-A", "EXCEPT", "AS-UNUSED"}, useServer: true},
		{name: "expand_sub_as_set", args: []string{"-Al", "SUB", "AS100:AS-CUST"}, useServer: true},
		{name: "expand_rset_v4", args: []string{"-Al", "RS4", "RS-MIXED", "AS100:RS-NETS"}, useServer: true},
		{name: "expand_rset_v6", args: []string{"-6Al", "RS6", "RS-V6"}, useServer: true},
		{name: "expand_rset_mixed", args: []string{"-xAJEl", "RSX", "RS-MIXED"}, useServer: true},
		{name: "expand_source_ripe_first", args: []string{"-S", "RIPE,RADB", "AS-SRC"}, useServer: true},
		{name: "expand_source_radb_first", args: []string{"-S", "RADB,RIPE", "AS-SRC"}, useServer: true},
		{name: "expand_source_env_var", args: []string{"AS-SRC"}, env: []string{"IRRD_SOURCES=RIPE"}, useServer: true},
		{name: "expand_allow_as23456", args: []string{"-23Jf", "0", "AS-32BIT"}, useServer: true},
		{name: "expand_allow_special_asns", args: []string{"-p3Jf", "0", "AS-32BIT"}, useServer: true},
		{name: "expand_allow_23456_and_special_prefixes", args: []string{"-2p", "AS-32BIT"}, useServer: true},
		{name: "expand_4byte_prefixes_without_3", args: []string{"AS-32BIT"}, useServer: true},
		{name: "expand_validate_asns_v4", args: []string{"-w", "-Jf", "100", "AS-VALIDATE"}, useServer: true},
		{name: "expand_validate_asns_v6", args: []string{"-6w", "-Jf", "100", "AS-VALIDATE"}, useServer: true},
		{name: "expand_validate_asns_asset", args: []string{"-w", "-Jt", "AS-VALIDATE"}, useServer: true},
		{name: "expand_prefix_range_plus", args: []string{"-m", "25", "192.0.2.0/24^+"}},
		{name: "expand_prefix_range_minus", args: []string{"-m", "25", "192.0.2.0/24^-"}},
		{name: "expand_prefix_range_nm", args: []string{"192.0.2.0/24^25-26"}},

		// --- 5. Error-Exit Parity Cases ---
		{name: "err_no_objects", args: []string{"-J"}, expectFail: true},
		{name: "err_4_and_6", args: []string{"-4", "-6", "192.0.2.0/24"}, expectFail: true},
		{name: "err_A_and_H", args: []string{"-A", "-H", "192.0.2.0/24"}, expectFail: true},
		{name: "err_two_vendors", args: []string{"-J", "-b", "192.0.2.0/24"}, expectFail: true},
		{name: "err_two_gens", args: []string{"-E", "-P", "192.0.2.0/24"}, expectFail: true},
		{name: "err_juniper_P_agg", args: []string{"-AJ", "192.0.2.0/24"}, expectFail: true},
		{name: "err_format_agg", args: []string{"-AF", "%n/%l", "192.0.2.0/24"}, expectFail: true},
		{name: "err_cisco_eacl_v6", args: []string{"-6E", "2001:db8::/32"}, expectFail: true},
		{name: "err_openbgpd_f0", args: []string{"-Bf", "0", "AS100"}, expectFail: true},
		{name: "err_w_on_prefix", args: []string{"-w", "192.0.2.0/24"}, expectFail: true},
		{name: "err_x_with_m", args: []string{"-xJ", "-m", "24", "192.0.2.0/24"}, expectFail: true},
		{name: "err_r_gt_R", args: []string{"-r", "26", "-R", "24", "192.0.2.0/24"}, expectFail: true},
		{name: "err_L_zero", args: []string{"-L", "0", "AS-TOP"}, expectFail: true},
		{name: "err_m_gt_32", args: []string{"-m", "33", "192.0.2.0/24"}, expectFail: true},
		{name: "err_D_on_juniper", args: []string{"-JD", "192.0.2.0/24"}, expectFail: true},
		{name: "err_s_on_juniper", args: []string{"-Js", "192.0.2.0/24"}, expectFail: true},
		{name: "err_M_on_cisco", args: []string{"-M", "foo", "192.0.2.0/24"}, expectFail: true},
		{name: "err_z_on_cisco", args: []string{"-z", "192.0.2.0/24"}, expectFail: true},
		{name: "err_6_aspath_no_w", args: []string{"-6f", "100", "AS100"}, expectFail: true},
	}

	return cases
}

func TestCOracleDifferentialSuite(t *testing.T) {

	t.Parallel()

	cBin := resolveCBinary(t)
	// Native mode differs from C bgpq3 on purpose (see docs/DEVIATIONS.md), so
	// compare bgpq3 mode, which a bgpq3 symlink selects.
	goBin := buildGoCLISymlink(t, buildGoCLI(t), "bgpq3")
	srv := setupOracleServer(t)

	cases := buildDifferentialCases()
	if len(cases) < 150 {
		t.Fatalf("expected >= 150 differential oracle cases, got %d", len(cases))
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			args := test.args
			if test.useServer {
				args = append([]string{"-h", srv.Addr()}, args...)
			}

			cOut, cErr, cCode := runCLI(t, cBin, args, test.env)
			goOut, goErr, goCode := runCLI(t, goBin, args, test.env)

			if test.expectFail {
				if cCode <= 0 || goCode != 1 {
					t.Fatalf("expected positive C exit code and Go exit code 1: cCode=%d goCode=%d\ncErr=%q\ngoErr=%q", cCode, goCode, cErr, goErr)
				}

				return
			}

			if cCode != 0 {
				t.Fatalf("C bgpq3 failed (code %d): %s", cCode, cErr)
			}

			if goCode != 0 {
				t.Fatalf("Go bgpsieve failed (code %d): %s", goCode, goErr)
			}

			if test.jsonEqual {
				assertJSONSemanticallyEqual(t, cOut, goOut)
				return
			}

			if goOut != cOut {
				t.Fatalf("output mismatch for args %v:\n--- C bgpq3 ---\n%s--- Go bgpsieve ---\n%s", args, cOut, goOut)
			}
		})
	}
}

func assertJSONSemanticallyEqual(t *testing.T, cJSON, goJSON string) {

	t.Helper()

	var cVal, goVal any
	if err := json.Unmarshal([]byte(cJSON), &cVal); err != nil {
		t.Fatalf("C output invalid JSON: %v\n%s", err, cJSON)
	}

	if err := json.Unmarshal([]byte(goJSON), &goVal); err != nil {
		t.Fatalf("Go output invalid JSON: %v\n%s", err, goJSON)
	}

	if !reflect.DeepEqual(cVal, goVal) {
		t.Fatalf("JSON semantic mismatch:\n--- C ---\n%s--- Go ---\n%s", cJSON, goJSON)
	}
}

// TestIntentionalCBugFixes documents and verifies the Section 2.4 intentional
// fixes where Go bgpsieve deliberately diverges from C bgpq3 v0.1.38.
func TestIntentionalCBugFixes(t *testing.T) {

	t.Parallel()

	cBin := resolveCBinary(t)
	goBin := buildGoCLI(t)
	srv := setupOracleServer(t)

	// Upstream defect #1: C bgpq3 crashes or mis-indexes on AS65535 (/65535 typo) in Juniper/Nokia/Huawei.
	t.Run("bug1_as65535_no_crash", func(t *testing.T) {

		t.Parallel()

		goOut, goErr, goCode := runCLI(t, goBin, []string{"-h", srv.Addr(), "-p", "-Jf", "65535", "AS65535"}, nil)
		if goCode != 0 || !strings.Contains(goOut, `"^65535(65535)*$"`) {
			t.Fatalf("Go AS65535 failed: code=%d err=%q out=%q", goCode, goErr, goOut)
		}
	})

	// Upstream defect #2: C bgpq3 -F reads before format pointer and prints extra blank line on \n suffix.
	t.Run("bug2_custom_format_trailing_newline", func(t *testing.T) {

		t.Parallel()

		goOut, goErr, goCode := runCLI(t, goBin, []string{"-F", `%n/%l\n`, "192.0.2.0/24"}, nil)
		if goCode != 0 || goOut != "192.0.2.0/24\n" {
			t.Fatalf("Go -F failed: code=%d err=%q out=%q", goCode, goErr, goOut)
		}
	})

	// Upstream defect #3: C bgpq3 has uninitialized max on single-length RPSL range ^n.
	t.Run("bug3_single_length_range", func(t *testing.T) {

		t.Parallel()

		goOut, goErr, goCode := runCLI(t, goBin, []string{"192.0.2.0/24^25"}, nil)
		if goCode != 0 || !strings.Contains(goOut, "192.0.2.0/25") || !strings.Contains(goOut, "192.0.2.128/25") {
			t.Fatalf("Go ^25 failed: code=%d err=%q out=%q", goCode, goErr, goOut)
		}
	})

	// Upstream defect #7: Cisco & Huawei -f 0 with single ASN erroneously emits "deny .*" in C.
	t.Run("bug7_cisco_and_huawei_f0_single_asn", func(t *testing.T) {

		t.Parallel()

		for _, flags := range [][]string{{"-f0", "AS100"}, {"-Uf0", "AS100"}} {
			cOut, _, _ := runCLI(t, cBin, append([]string{"-h", srv.Addr()}, flags...), nil)
			goOut, goErr, goCode := runCLI(t, goBin, append([]string{"-h", srv.Addr()}, flags...), nil)
			if goCode != 0 || strings.Contains(goOut, "deny .*") {
				t.Fatalf("Go %v failed or emitted spurious deny: code=%d err=%q out=%q", flags, goCode, goErr, goOut)
			}

			if !strings.Contains(cOut, "deny .*") {
				t.Logf("note: C %v output did not contain deny .*: %q", flags, cOut)
			}
		}
	})

	// Upstream defect #8: Cisco EACL /32 outputs host 255.255.255.255 in Go (C erroneously outputs host 0.0.0.0).
	t.Run("bug8_cisco_eacl_host32_netmask", func(t *testing.T) {

		t.Parallel()

		cOut, _, _ := runCLI(t, cBin, []string{"-E", "192.0.2.1/32"}, nil)
		goOut, goErr, goCode := runCLI(t, goBin, []string{"-E", "192.0.2.1/32"}, nil)
		if goCode != 0 || !strings.Contains(goOut, "permit ip host 192.0.2.1 host 255.255.255.255") {
			t.Fatalf("Go EACL /32 failed: code=%d err=%q out=%q", goCode, goErr, goOut)
		}

		if !strings.Contains(cOut, "host 0.0.0.0") {
			t.Logf("note: C EACL /32 output: %q", cOut)
		}
	})

	// Upstream defect #9: RADB leading-zero decimal IPv4 (010.0.0.0/24 -> 10.0.0.0/24, not octal 8.0.0.0/24).
	t.Run("bug9_leading_zero_ipv4_decimal", func(t *testing.T) {

		t.Parallel()

		goOut, goErr, goCode := runCLI(t, goBin, []string{"010.0.0.0/24"}, nil)
		if goCode != 0 || !strings.Contains(goOut, "permit 10.0.0.0/24") {
			t.Fatalf("Go leading-zero IPv4 failed: code=%d err=%q out=%q", goCode, goErr, goOut)
		}
	})

	// Upstream defect #15: Nokia classic -NG emits trailing exit\ncommit\n in Go (omitted in C).
	t.Run("bug15_nokia_classic_oaspath_commit", func(t *testing.T) {

		t.Parallel()

		goOut, goErr, goCode := runCLI(t, goBin, []string{"-h", srv.Addr(), "-NG", "100", "AS-BASIC"}, nil)
		if goCode != 0 || !strings.HasSuffix(goOut, "exit\ncommit\n") {
			t.Fatalf("Go Nokia -NG failed: code=%d err=%q out=%q", goCode, goErr, goOut)
		}
	})

	// Bonus C bug discovered by this oracle: in -x mixed-AF mode, C passes maxlen=0
	// to sx_prefix_range_parse for IPv6 ranges and clamps max=0, silently dropping them.
	t.Run("mixed_af_ipv6_prefix_range_not_dropped", func(t *testing.T) {

		t.Parallel()

		goOut, goErr, goCode := runCLI(t, goBin, []string{"-h", srv.Addr(), "-xAJEl", "RSX", "RS-MIXED-V6RANGE"}, nil)
		if goCode != 0 || !strings.Contains(goOut, "route-filter 2001:db8:2::/48 prefix-length-range /49-/49;") {
			t.Fatalf("Go mixed-AF IPv6 range failed: code=%d err=%q out=%q", goCode, goErr, goOut)
		}
	})
}
