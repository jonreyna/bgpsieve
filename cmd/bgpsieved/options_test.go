package main

import (
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/internal/config"
)

func TestReloadKeepsLastGoodLevel(t *testing.T) {
	t.Parallel()
	var level slog.LevelVar
	logger := slog.New(slog.DiscardHandler)
	name := "debug"
	opts := &config.LoadOptions{LogLevel: &name, Getenv: emptyEnv}
	reloadLogLevel(t.Context(), opts, &level, logger)
	if level.Level() != slog.LevelDebug {
		t.Fatal("debug not applied")
	}
	opts.ConfigPath = filepath.Join(t.TempDir(), "missing")
	name = "warn"
	reloadLogLevel(t.Context(), opts, &level, logger)
	if level.Level() != slog.LevelDebug {
		t.Fatal("failed reload changed log level")
	}
}

func TestOperatorFlags(t *testing.T) {
	t.Parallel()
	opts, _, err := parseDaemonFlags([]string{
		"--template-dir=custom", "--rpki-vrps-path=file", "--rpki-vrps-url=",
		"--rpki-slurm-path=local", "--rpki-refresh-interval=2m", "--rpki-max-age=3h",
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if *opts.TemplateDir != "custom" || *opts.RPKIVRPsPath != "file" || *opts.RPKIVRPsURL != "" ||
		*opts.RPKISLURMPath != "local" || *opts.RPKIRefreshInterval != 2*time.Minute || *opts.RPKIMaxAge != 3*time.Hour {
		t.Fatal("lost explicit option")
	}
	var backends backendFlag
	if err := backends.Set("local=localhost:43"); err != nil || backends.String() != "local=localhost:43" {
		t.Fatalf("backend %s: %v", &backends, err)
	}
}

func TestOfflineValidation(t *testing.T) {
	t.Parallel()
	runArgs := func(args ...string) error { return run(t.Context(), args, emptyEnv, io.Discard, io.Discard) }
	if err := runArgs("--help"); err != nil {
		t.Fatal(err)
	}
	if err := runArgs("extra"); !errors.Is(err, errUnexpectedArgs) {
		t.Fatalf("unexpected args: %v", err)
	}
	dir := t.TempDir()
	if err := runArgs("--validate-config", "--template-dir", dir); err != nil {
		t.Fatal(err)
	}
	if err := runArgs("--validate-config", "--template-dir", filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing templates accepted")
	}
}
