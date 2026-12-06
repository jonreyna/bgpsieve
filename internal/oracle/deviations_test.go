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
	for _, f := range entries {
		if f == "deviations_test.go" {
			continue
		}

		b, readErr := os.ReadFile(f)
		if readErr != nil {
			t.Fatalf("read %s: %v", f, readErr)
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
