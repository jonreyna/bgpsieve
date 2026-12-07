package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pborman/getopt/v2"

	"github.com/jonreyna/bgpsieve"
)

func TestManPagesStayInSyncWithFlags(t *testing.T) {

	t.Parallel()

	manBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "man", "bgpsieve.1"))
	if err != nil {
		t.Fatalf("read docs/man/bgpsieve.1: %v", err)
	}

	manText := string(manBytes)
	for _, section := range []string{".TH BGPSIEVE 1", ".SH NAME", ".SH SYNOPSIS", ".SH EXIT STATUS"} {
		if !strings.Contains(manText, section) {
			t.Errorf("docs/man/bgpsieve.1 missing required roff section %q", section)
		}
	}

	// Verify every registered long flag is documented in bgpsieve.1.
	set := getopt.New()
	_ = registerLongFlags(set, bgpsieve.CompatNative)
	set.VisitAll(func(opt getopt.Option) {

		longName := opt.LongName()
		if longName == "" {
			return
		}

		roffFlag := `\-\-` + strings.ReplaceAll(longName, "-", `\-`)
		if !strings.Contains(manText, roffFlag) {
			t.Errorf("long flag --%s is missing from docs/man/bgpsieve.1 (expected %q)", longName, roffFlag)
		}
	})

	// Also verify bgpsieved.1 exists and has required roff headers.
	daemonManBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "man", "bgpsieved.1"))
	if err != nil {
		t.Fatalf("read docs/man/bgpsieved.1: %v", err)
	}

	daemonText := string(daemonManBytes)
	for _, section := range []string{".TH BGPSIEVED 1", ".SH NAME", ".SH SYNOPSIS", ".SH OPTIONS"} {
		if !strings.Contains(daemonText, section) {
			t.Errorf("docs/man/bgpsieved.1 missing required roff section %q", section)
		}
	}
}
