package oracle_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestIntentionalBgpq4Deviations verifies intentional bug fixes where bgpsieve
// in bgpq4 mode deliberately improves on C bgpq4 1.17.
func TestIntentionalBgpq4Deviations(t *testing.T) {

	t.Parallel()

	goBin := buildGoCLI(t)
	goBgpq4 := buildGoCLISymlink(t, goBin, "bgpq4")
	srv := setupOracleServer(t)

	// BGPQ4-1: upstream bgpq4 main.c checks *(mc+1) == '\n' instead of 'n',
	// rejecting \n in -M match strings. bgpsieve unescapes \n properly.
	t.Run("juniper_match_newline_escape", func(t *testing.T) {

		t.Parallel()

		goOut, goErr, goCode := runCLI(t, goBgpq4, []string{
			"-h", srv.Addr(), "-AJE", "-l", "POL/TERM", "-M", `community blackhole;\n    protocol bgp`, "AS-BASIC",
		}, nil)
		if goCode != 0 || !strings.Contains(goOut, "community blackhole;\n    protocol bgp;") {
			t.Fatalf("Go bgpq4 -M \\n failed: code=%d err=%q out=%q", goCode, goErr, goOut)
		}
	})

	// BGPQ4-2: upstream bgpq4 turns on prefix-list sequence numbers for -e and
	// then refuses them in AS-path modes, so -e -f and -e -G always fail.
	// bgpsieve numbers Arista entries only in prefix modes.
	t.Run("arista_as_path_without_sequence", func(t *testing.T) {

		t.Parallel()

		for _, mode := range []string{"-f", "-G"} {
			goOut, goErr, goCode := runCLI(t, goBgpq4, []string{"-h", srv.Addr(), "-e", mode, "100", "AS-BASIC"}, nil)
			if goCode != 0 || !strings.Contains(goOut, "ip as-path access-list NN permit") {
				t.Errorf("Go bgpq4 -e %s failed: code=%d err=%q out=%q", mode, goCode, goErr, goOut)
			}
		}
	})
}

// TestNativeModeDeviations verifies where bgpsieve's native mode differs on
// purpose from C bgpq3 and bgpq4, while bgpq3 and bgpq4 modes keep the C
// output.
func TestNativeModeDeviations(t *testing.T) {

	t.Parallel()

	goBin := buildGoCLI(t)
	goBgpq3 := buildGoCLISymlink(t, goBin, "bgpq3")
	goBgpq4 := buildGoCLISymlink(t, goBin, "bgpq4")
	srv := setupOracleServer(t)

	run := func(t *testing.T, bin string, args ...string) (string, string, int) {
		t.Helper()
		return runCLI(t, bin, append([]string{"-h", srv.Addr()}, args...), nil)
	}

	// NATIVE-1: C bgpq3's -f 0 regex "^.*(100)$" also matches AS1100.
	t.Run("cisco_arista_f0_matches_whole_asns", func(t *testing.T) {

		t.Parallel()

		for _, args := range [][]string{{"-f", "0", "AS-BASIC"}, {"-e", "-f", "0", "AS-BASIC"}} {
			out, errOut, code := run(t, goBin, args...)
			if code != 0 || !strings.Contains(out, "permit ^([0-9]+_)*(100|200|300|400)$") {
				t.Errorf("native %v: code=%d err=%q out=%q", args, code, errOut, out)
			}
		}

		out, errOut, code := run(t, goBgpq3, "-f", "0", "AS-BASIC")
		if code != 0 || !strings.Contains(out, "permit ^.*(100|200|300|400)$") {
			t.Errorf("bgpq3 -f 0: code=%d err=%q out=%q", code, errOut, out)
		}
	})

	// NATIVE-2: bgpq4 1.17 prints a comma after the Huawei XPL as-path-list
	// name when the peer ASN isn't in the set.
	t.Run("huawei_xpl_as_path_list_without_stray_comma", func(t *testing.T) {

		t.Parallel()

		out, errOut, code := run(t, goBin, "-u", "-f", "999", "AS-BASIC")
		if code != 0 || !strings.HasPrefix(out, "xpl as-path-list NN\n  regular ^999(") {
			t.Errorf("native -u -f 999: code=%d err=%q out=%q", code, errOut, out)
		}

		out, errOut, code = run(t, goBgpq4, "-u", "-f", "999", "AS-BASIC")
		if code != 0 || !strings.HasPrefix(out, "xpl as-path-list NN,\n") {
			t.Errorf("bgpq4 -u -f 999: code=%d err=%q out=%q", code, errOut, out)
		}
	})

	// NATIVE-3: C bgpq3 folds 32-bit ASNs into AS23456 unless -3 is given.
	t.Run("asn32_by_default", func(t *testing.T) {

		t.Parallel()

		out, errOut, code := run(t, goBin, "-f", "100", "AS-32BIT")
		if code != 0 || !strings.Contains(out, "196618") {
			t.Errorf("native -f 100 AS-32BIT: code=%d err=%q out=%q", code, errOut, out)
		}

		out, errOut, code = run(t, goBgpq3, "-f", "100", "AS-32BIT")
		if code != 0 || strings.Contains(out, "196618") {
			t.Errorf("bgpq3 -f 100 AS-32BIT: code=%d err=%q out=%q", code, errOut, out)
		}
	})

	// NATIVE-4: -n2 and -H <asn> are bgpq4 flags that native mode would read
	// as -n -2 and as hyper-aggregation of an object.
	t.Run("bgpq4_only_flag_forms_rejected", func(t *testing.T) {

		t.Parallel()

		for _, test := range []struct {
			args []string
			hint string
		}{
			{[]string{"-n2", "AS-BASIC"}, "--vendor nokia-srl"},
			{[]string{"-H", "65000", "AS-BASIC"}, "--compat bgpq4"},
		} {
			_, errOut, code := run(t, goBin, test.args...)
			if code != 1 || !strings.Contains(errOut, test.hint) {
				t.Errorf("native %v: code=%d err=%q, want exit 1 naming %s", test.args, code, errOut, test.hint)
			}
		}
	})

	// NATIVE-5: glibc's getopt moves flags written after the objects to the
	// front; bgpsieve stops at the first object in every mode.
	t.Run("arguments_after_first_object_not_permuted", func(t *testing.T) {

		t.Parallel()

		for _, bin := range []string{goBin, goBgpq3, goBgpq4} {
			_, errOut, code := run(t, bin, "AS-BASIC", "-J")
			if code == 0 || !strings.Contains(errOut, `"-J"`) {
				t.Errorf("%s AS-BASIC -J: code=%d err=%q, want -J rejected as an object", filepath.Base(bin), code, errOut)
			}
		}
	})
}

// TestDocumentedDeviationsHaveTests parses docs/DEVIATIONS.md and verifies that
// every listed deviation references an existing test and subtest in internal/oracle.
func TestDocumentedDeviationsHaveTests(t *testing.T) {

	t.Parallel()

	docBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "DEVIATIONS.md"))
	if err != nil {
		t.Fatalf("read docs/DEVIATIONS.md: %v", err)
	}

	entries, err := filepath.Glob("*_test.go")
	if err != nil || len(entries) == 0 {
		t.Fatalf("glob oracle test files: %v", err)
	}

	var allTestSrc strings.Builder
	for _, file := range entries {
		if file == "deviations_test.go" {
			continue
		}

		b, readErr := os.ReadFile(file)
		if readErr != nil {
			t.Fatalf("read %s: %v", file, readErr)
		}

		allTestSrc.Write(b)
		allTestSrc.WriteByte('\n')
	}

	selfBytes, err := os.ReadFile("deviations_test.go")
	if err != nil {
		t.Fatalf("read deviations_test.go: %v", err)
	}

	allTestSrc.Write(selfBytes)
	corpus := allTestSrc.String()

	re := regexp.MustCompile("`(Test[A-Za-z0-9_]+)/([A-Za-z0-9_]+)`")
	matches := re.FindAllStringSubmatch(string(docBytes), -1)
	if len(matches) < 10 {
		t.Fatalf("expected at least 10 documented deviation tests in docs/DEVIATIONS.md, found %d", len(matches))
	}

	for _, m := range matches {
		fnName, subName := m[1], m[2]
		if !strings.Contains(corpus, "func "+fnName+"(") {
			t.Errorf("docs/DEVIATIONS.md references missing test function %s", fnName)
		}

		if !strings.Contains(corpus, `"`+subName+`"`) {
			t.Errorf("docs/DEVIATIONS.md references missing subtest %s/%s", fnName, subName)
		}
	}
}
