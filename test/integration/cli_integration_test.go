//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestCLIBinaryHermeticIntegration(t *testing.T) {

	t.Parallel()

	binPath := filepath.Join(t.TempDir(), "bgpsieve")
	build := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, "../../cmd/bgpsieve")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/bgpsieve: %v\n%s", err, string(out))
	}

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("RIPE", "!iAS-ELTEL,1", "AS20597")
	srv.SetFixture("RIPE", "!gas20597", "81.9.0.0/24", "81.9.1.0/24", "10.0.0.0/24")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath,
		"-h", srv.Addr(),
		"-AJEl", "eltel/specifics",
		"--strip-bogons",
		"AS-ELTEL",
	)

	cmd.Env = append(os.Environ(), "IRRD_SOURCES=RIPE")

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		t.Fatalf("bgpsieve binary failed: %v\nstderr=%s", runErr, stderr.String())
	}

	out := stdout.String()
	if !strings.Contains(out, "route-filter 81.9.0.0/23 prefix-length-range /24-/24;") || strings.Contains(out, "10.0.0.0/24") {
		t.Fatalf("unexpected CLI output:\n%s", out)
	}

	// Verify --version exits 0 and includes original author attribution.
	verCmd := exec.CommandContext(ctx, binPath, "--version")
	verOut, err := verCmd.CombinedOutput()
	if err != nil || !strings.Contains(string(verOut), "Alexandre Snarskii") {
		t.Fatalf("--version failed: err=%v out=%q", err, string(verOut))
	}
}
