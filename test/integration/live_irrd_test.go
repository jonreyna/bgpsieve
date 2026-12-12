//go:build live_irrd

package integration_test

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/rpki"
)

// TestLiveIRRdSmoke runs a small fixed set of queries serially against a live
// IRRd server so public operators are not hit by parallel bursts.
//
//nolint:paralleltest // Polite live IRRd rate limit requires serial execution.
func TestLiveIRRdSmoke(t *testing.T) {

	host := strings.TrimSpace(os.Getenv("BGPSIEVE_LIVE_IRRD_HOST"))
	if host == "" {
		host = "rr.ntt.net:43"
	}

	tmpDir := t.TempDir()
	goBin := filepath.Join(tmpDir, "bgpsieve")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", goBin, "../../cmd/bgpsieve")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build bgpsieve: %v\n%s", err, out)
	}

	cBin := strings.TrimSpace(os.Getenv("BGPQ3_BIN"))
	hasCOracle := false
	if cBin != "" {
		if st, err := os.Stat(cBin); err == nil && !st.IsDir() {
			hasCOracle = true
		}
	}

	// A nonempty render alone cannot detect an empty pseudo-object reply.
	client := irrd.NewClient(host, irrd.WithIOTimeout(15*time.Second))
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	prefix := netip.MustParsePrefix("1.1.1.0/24")
	table, err := rpki.LoadFromIRRd(ctx, client, rpki.IRRdOptions{Addr: host, Prefixes: []netip.Prefix{prefix}})
	if err != nil || table.Len() == 0 || table.Validate(prefix, 13335) != rpki.Valid {
		t.Fatalf("live covering lookup: records=%d err=%v", table.Len(), err)
	}

	// Keep live smoke queries strictly small and polite (<= 10 fixed queries).
	cases := []struct {
		name string
		args []string
	}{
		{name: "as20597_ipv4_cisco", args: []string{"-h", host, "-l", "ELTEL", "AS20597"}},
		{name: "as20597_ipv4_agg_juniper", args: []string{"-h", host, "-AJEl", "eltel/v4", "AS20597"}},
		{name: "as20597_ipv6_agg_cisco", args: []string{"-h", host, "-6Al", "ELTEL6", "AS20597"}},
		{name: "as20597_hyperagg", args: []string{"-h", host, "-Hl", "ELTEL-H", "AS20597"}},
		{name: "as_eltel_sources_ripe_radb", args: []string{"-h", host, "-S", "RIPE,RADB", "-Al", "ELTEL-S", "AS-ELTEL"}},
		{name: "as_eltel_aspath_validated", args: []string{"-h", host, "-3wf", "20597", "-l", "ELTEL-AS", "AS-ELTEL"}},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) { //nolint:paralleltest // Polite live IRRd queries stay serial.

			qCtx, qCancel := context.WithTimeout(ctx, 25*time.Second)
			defer qCancel()

			var goOut, goErr bytes.Buffer
			goCmd := exec.CommandContext(qCtx, goBin, test.args...)
			goCmd.Stdout = &goOut
			goCmd.Stderr = &goErr
			if err := goCmd.Run(); err != nil {
				t.Fatalf("bgpsieve %v failed: %v\nstderr=%s", test.args, err, goErr.String())
			}

			if strings.TrimSpace(goOut.String()) == "" {
				t.Fatalf("bgpsieve %v produced empty stdout", test.args)
			}

			if !hasCOracle {
				return
			}

			var cOut, cErr bytes.Buffer
			cCmd := exec.CommandContext(qCtx, cBin, test.args...)
			cCmd.Stdout = &cOut
			cCmd.Stderr = &cErr
			if err := cCmd.Run(); err != nil {
				t.Fatalf("c bgpq3 %v failed: %v\nstderr=%s", test.args, err, cErr.String())
			}

			if goOut.String() != cOut.String() {
				t.Fatalf("live IRRd parity mismatch for %v\n--- go ---\n%s\n--- c ---\n%s",
					test.args, goOut.String(), cOut.String())
			}
		})
	}
}
