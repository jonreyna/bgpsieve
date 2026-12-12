package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/internal/config"
)

func mapEnv(values map[string]string) func(string) string {
	return func(k string) string { return values[k] }
}

func TestLoadDefaultsAndExampleYAML(t *testing.T) {

	t.Parallel()

	emptyDir := t.TempDir()
	cfg, err := config.Load(&config.LoadOptions{
		Getenv:          mapEnv(nil),
		Getwd:           func() (string, error) { return emptyDir, nil },
		UserHomeDir:     func() (string, error) { return emptyDir, nil },
		SystemConfigDir: filepath.Join(emptyDir, "etc"),
	})

	if err != nil {
		t.Fatalf("Load defaults failed: %v", err)
	}

	if cfg.Source != config.DefaultSourceLabel {
		t.Fatalf("Source = %q, want %q", cfg.Source, config.DefaultSourceLabel)
	}

	if cfg.Server.Listen != ":8080" || cfg.IRRd.DefaultBackend != "ntt" || !cfg.IRRd.Polite.Enabled || cfg.Server.TrustedProxies.Header != "X-Forwarded-For" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	examplePath := filepath.Join("..", "..", "configs", "bgpsieved.example.yaml")
	exCfg, err := config.Load(&config.LoadOptions{
		ConfigPath:      examplePath,
		Getenv:          mapEnv(nil),
		Getwd:           func() (string, error) { return emptyDir, nil },
		UserHomeDir:     func() (string, error) { return emptyDir, nil },
		SystemConfigDir: filepath.Join(emptyDir, "etc"),
	})

	if err != nil {
		t.Fatalf("Load example YAML failed: %v", err)
	}

	if exCfg.Source != examplePath {
		t.Fatalf("example Source = %q, want %q", exCfg.Source, examplePath)
	}
}

func TestDiscoveryPriorityAndFailFast(t *testing.T) {

	t.Parallel()

	root := t.TempDir()
	wdVal := filepath.Join(root, "wd")
	xdg := filepath.Join(root, "xdg")
	home := filepath.Join(root, "home")
	sys := filepath.Join(root, "sys")

	writeCfg := func(path, listen string) {

		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}

		if err := os.WriteFile(path, []byte("server:\n  listen: "+listen+"\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	sysFile := filepath.Join(sys, "bgpsieved.yaml")
	homeFile := filepath.Join(home, ".config", "bgpsieve", "bgpsieved.yaml")
	xdgFile := filepath.Join(xdg, "bgpsieve", "bgpsieved.yaml")
	wdFile := filepath.Join(wdVal, "bgpsieved.yaml")
	envFile := filepath.Join(root, "env.yaml")
	flagFile := filepath.Join(root, "flag.yaml")

	writeCfg(sysFile, ":9005")

	// 5. System config wins when lower layers absent.
	cfg, err := config.Load(&config.LoadOptions{
		Getenv:          mapEnv(nil),
		Getwd:           func() (string, error) { return wdVal, nil },
		UserHomeDir:     func() (string, error) { return home, nil },
		SystemConfigDir: sys,
	})

	if err != nil || cfg.Server.Listen != ":9005" || cfg.Source != sysFile {
		t.Fatalf("system discovery got listen=%v source=%v err=%v", cfg, sysFile, err)
	}

	// 4b. ~/.config/bgpsieve beats /etc/bgpsieve.
	writeCfg(homeFile, ":9004")
	cfg, err = config.Load(&config.LoadOptions{
		Getenv:          mapEnv(nil),
		Getwd:           func() (string, error) { return wdVal, nil },
		UserHomeDir:     func() (string, error) { return home, nil },
		SystemConfigDir: sys,
	})

	if err != nil || cfg.Server.Listen != ":9004" || cfg.Source != homeFile {
		t.Fatalf("home XDG discovery got listen=%v err=%v", cfg, err)
	}

	// 4a. $XDG_CONFIG_HOME beats ~/.config.
	writeCfg(xdgFile, ":9003")
	cfg, err = config.Load(&config.LoadOptions{
		Getenv:          mapEnv(map[string]string{"XDG_CONFIG_HOME": xdg}),
		Getwd:           func() (string, error) { return wdVal, nil },
		UserHomeDir:     func() (string, error) { return home, nil },
		SystemConfigDir: sys,
	})

	if err != nil || cfg.Server.Listen != ":9003" || cfg.Source != xdgFile {
		t.Fatalf("XDG_CONFIG_HOME discovery got listen=%v err=%v", cfg, err)
	}

	// 3. ./bgpsieved.yaml beats XDG.
	writeCfg(wdFile, ":9002")
	cfg, err = config.Load(&config.LoadOptions{
		Getenv:          mapEnv(map[string]string{"XDG_CONFIG_HOME": xdg}),
		Getwd:           func() (string, error) { return wdVal, nil },
		UserHomeDir:     func() (string, error) { return home, nil },
		SystemConfigDir: sys,
	})

	if err != nil || cfg.Server.Listen != ":9002" || cfg.Source != wdFile {
		t.Fatalf("cwd discovery got listen=%v err=%v", cfg, err)
	}

	// 2. BGPSIEVE_CONFIG beats ./bgpsieved.yaml.
	writeCfg(envFile, ":9001")
	cfg, err = config.Load(&config.LoadOptions{
		Getenv:          mapEnv(map[string]string{"BGPSIEVE_CONFIG": envFile, "XDG_CONFIG_HOME": xdg}),
		Getwd:           func() (string, error) { return wdVal, nil },
		UserHomeDir:     func() (string, error) { return home, nil },
		SystemConfigDir: sys,
	})

	if err != nil || cfg.Server.Listen != ":9001" || cfg.Source != envFile {
		t.Fatalf("BGPSIEVE_CONFIG discovery got listen=%v err=%v", cfg, err)
	}

	// 1. Explicit --config beats BGPSIEVE_CONFIG.
	writeCfg(flagFile, ":9000")
	cfg, err = config.Load(&config.LoadOptions{
		ConfigPath:      flagFile,
		Getenv:          mapEnv(map[string]string{"BGPSIEVE_CONFIG": envFile}),
		Getwd:           func() (string, error) { return wdVal, nil },
		UserHomeDir:     func() (string, error) { return home, nil },
		SystemConfigDir: sys,
	})

	if err != nil || cfg.Server.Listen != ":9000" || cfg.Source != flagFile {
		t.Fatalf("--config discovery got listen=%v err=%v", cfg, err)
	}

	// Fail fast when explicit --config or BGPSIEVE_CONFIG is missing.
	if _, err := config.Load(&config.LoadOptions{ConfigPath: filepath.Join(root, "missing.yaml"), Getenv: mapEnv(nil)}); err == nil {
		t.Fatal("expected fail-fast error for missing --config")
	}

	if _, err := config.Load(&config.LoadOptions{Getenv: mapEnv(map[string]string{"BGPSIEVE_CONFIG": filepath.Join(root, "missing.yaml")})}); err == nil {
		t.Fatal("expected fail-fast error for missing BGPSIEVE_CONFIG")
	}
}

func TestKnownFieldsEnvPrecedenceCLIOverridesAndRedaction(t *testing.T) {

	t.Parallel()

	dir := t.TempDir()
	tplDir := filepath.Join(dir, "templates")
	if err := os.Mkdir(tplDir, 0o750); err != nil {
		t.Fatalf("mkdir templates: %v", err)
	}

	// Unknown YAML field must fail loudly via KnownFields(true).
	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("server:\n  unknown_typo_key: true\n"), 0o600); err != nil {
		t.Fatalf("write bad.yaml: %v", err)
	}

	if _, err := config.Load(&config.LoadOptions{ConfigPath: badPath, Getenv: mapEnv(nil)}); err == nil {
		t.Fatal("expected error for unknown YAML field")
	}

	// Valid JSON file is accepted natively by YAML 1.2.
	jsonPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(jsonPath, []byte(`{"server":{"listen":":7000"},"logging":{"level":"warn"}}`), 0o600); err != nil {
		t.Fatalf("write cfg.json: %v", err)
	}

	// PORT fallback when BGPSIEVE_LISTEN is unset.
	cfgPort, err := config.Load(&config.LoadOptions{
		ConfigPath: jsonPath,
		Getenv:     mapEnv(map[string]string{"PORT": "9999"}),
	})

	if err != nil || cfgPort.Server.Listen != ":9999" {
		t.Fatalf("PORT fallback failed: cfg=%+v err=%v", cfgPort, err)
	}

	// Full env + CLI override merge + secret redaction.
	cliListen := "127.0.0.1:8181"
	cliMetrics := "127.0.0.1:9191"
	cliLevel := "debug"
	cliFormat := "gcp_json"
	cliUI := false
	cliDefaultBackend := "local"
	cliPolite := false

	cfg, err := config.Load(&config.LoadOptions{
		ConfigPath:       jsonPath,
		Listen:           &cliListen,
		MetricsListen:    &cliMetrics,
		LogLevel:         &cliLevel,
		LogFormat:        &cliFormat,
		EnableUI:         &cliUI,
		TemplateDir:      &tplDir,
		DefaultBackend:   &cliDefaultBackend,
		PublicPoliteMode: &cliPolite,
		Backends:         map[string]string{"local": "127.0.0.1:4343"},
		Getenv: mapEnv(map[string]string{
			"BGPSIEVE_LISTEN":               ":8282",
			"BGPSIEVE_METRICS_LISTEN":       ":9292",
			"BGPSIEVE_ENABLE_PPROF":         "true",
			"BGPSIEVE_CORS_ALLOWED_ORIGINS": "https://a.example, https://b.example",
			"BGPSIEVE_UI_ENABLED":           "true",
			"BGPSIEVE_LOG_LEVEL":            "error",
			"BGPSIEVE_LOG_FORMAT":           "text",
			"BGPSIEVE_DEFAULT_BACKEND":      "radb",
			"BGPSIEVE_BACKENDS":             "radb=whois.radb.net:43,ntt=rr.ntt.net",
			"BGPSIEVE_IRRD_IDENTIFY":        "custom-id/1.0",
			"BGPSIEVE_PUBLIC_POLITE_MODE":   "true",
			"BGPSIEVE_CACHE_TTL":            "5m",
			"BGPSIEVE_CACHE_STALE_TTL":      "30m",
			"BGPSIEVE_ADMIN_TOKEN":          "fixture-for-administrative-tests-only",
			"BGPSIEVE_TRUSTED_PROXY_HEADER": "CF-Connecting-IP",
			"BGPSIEVE_TRUSTED_PROXY_CIDRS":  "10.42.0.0/16, 172.16.0.0/12",
		}),
	})

	if err != nil {
		t.Fatalf("Load merged config failed: %v", err)
	}

	if cfg.Server.TrustedProxies.Header != "CF-Connecting-IP" || len(cfg.Server.TrustedProxies.CIDRs) != 2 || cfg.Server.TrustedProxies.CIDRs[0] != "10.42.0.0/16" {
		t.Fatalf("unexpected trusted proxy env override: %+v", cfg.Server.TrustedProxies)
	}

	if cfg.Server.Listen != cliListen || cfg.Server.MetricsListen != cliMetrics || !cfg.Server.EnablePprof {
		t.Fatalf("unexpected server config: %+v", cfg.Server)
	}

	if len(cfg.Server.CORSAllowedOrigins) != 2 || cfg.UI.Enabled || cfg.Logging.Level != "debug" || cfg.Logging.Format != "gcp_json" {
		t.Fatalf("unexpected merged fields: %+v", cfg)
	}

	if cfg.IRRd.DefaultBackend != "local" || cfg.IRRd.Backends["ntt"] != "rr.ntt.net:43" || cfg.IRRd.Polite.Enabled {
		t.Fatalf("unexpected irrd config: %+v", cfg.IRRd)
	}

	if cfg.Cache.TTL != 5*time.Minute || cfg.Cache.StaleTTL != 30*time.Minute {
		t.Fatalf("unexpected cache config: %+v", cfg.Cache)
	}

	redacted, err := cfg.RedactedYAML()
	if err != nil {
		t.Fatalf("RedactedYAML failed: %v", err)
	}

	text := string(redacted)
	if strings.Contains(text, "fixture-for-administrative-tests-only") || !strings.Contains(text, "admin_token: REDACTED") {
		t.Fatalf("secret not redacted in YAML:\n%s", text)
	}

	if cfg.Security.AdminToken != "fixture-for-administrative-tests-only" {
		t.Fatal("RedactedYAML mutated original Config")
	}
}

func TestValidationAndParseErrors(t *testing.T) {

	t.Parallel()

	var nilCfg *config.Config
	if err := nilCfg.Validate(); err == nil {
		t.Fatal("expected nil Validate error")
	}

	if _, err := nilCfg.RedactedYAML(); err == nil {
		t.Fatal("expected nil RedactedYAML error")
	}

	badCases := []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"empty_listen", func(c *config.Config) { c.Server.Listen = "" }},
		{"pprof_without_metrics", func(c *config.Config) { c.Server.EnablePprof = true }},
		{"bad_timeout", func(c *config.Config) { c.Server.ReadTimeout = 0 }},
		{"bad_proxy_cidr", func(c *config.Config) { c.Server.TrustedProxies.CIDRs = []string{"not-a-cidr"} }},
		{"negative_hsts_max_age", func(c *config.Config) { c.Server.HSTSMaxAge = -time.Second }},
		{"bad_log_level", func(c *config.Config) { c.Logging.Level = "verbose" }},
		{"bad_log_format", func(c *config.Config) { c.Logging.Format = "xml" }},
		{"empty_backends", func(c *config.Config) { c.IRRd.Backends = nil }},
		{"empty_default_backend", func(c *config.Config) { c.IRRd.DefaultBackend = "" }},
		{"missing_default_backend", func(c *config.Config) { c.IRRd.DefaultBackend = "unknown" }},
		{"bad_backend_addr", func(c *config.Config) { c.IRRd.Backends["ntt"] = "" }},
		{"bad_upstream_timeout", func(c *config.Config) { c.IRRd.UpstreamTimeout = 0 }},
		{"bad_pool_limits", func(c *config.Config) { c.IRRd.Pool.MaxTotalConns = 0 }},
		{"bad_polite_limits", func(c *config.Config) { c.IRRd.Polite.RequestsPerSecond = 0 }},
		{"negative_cache_ttl", func(c *config.Config) { c.Cache.TTL = -time.Second }},
		{"stale_lt_ttl", func(c *config.Config) { c.Cache.TTL = time.Hour; c.Cache.StaleTTL = time.Minute }},
		{"negative_cache_entries", func(c *config.Config) { c.Cache.MaxEntries = -1 }},
		{"negative_rate_limit", func(c *config.Config) { c.Limits.RateLimitRPMPerIP = -1 }},
		{"zero_max_objects", func(c *config.Config) { c.Limits.MaxObjectsPerRequest = 0 }},
		{"zero_max_prefixes", func(c *config.Config) { c.Limits.MaxPrefixes = 0 }},
		{"missing_template_dir", func(c *config.Config) { c.Plugins.TemplateDir = "/nonexistent-bgpsieve-tpl" }},
		{"rpki_both_path_and_url", func(c *config.Config) {
			c.RPKI.VRPsPath = "/tmp/vrps.json"
			c.RPKI.VRPsURL = "https://example.net/vrps.json"
		}},
		{"rpki_slurm_without_vrps", func(c *config.Config) { c.RPKI.SLURMPath = "/tmp/local.slurm" }},
		{"rpki_bad_url_scheme", func(c *config.Config) { c.RPKI.VRPsURL = "file:///etc/passwd" }},
		{"rpki_zero_refresh", func(c *config.Config) { c.RPKI.RefreshInterval = 0 }},
		{"rpki_zero_max_age", func(c *config.Config) { c.RPKI.MaxAge = 0 }},
		{"rpki_zero_max_bytes", func(c *config.Config) { c.RPKI.MaxBytes = 0 }},
		{"rpki_zero_max_vrps", func(c *config.Config) { c.RPKI.MaxVRPs = 0 }},
	}

	for _, test := range badCases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			c := config.Default()
			test.mutate(c)
			if err := c.Validate(); err == nil {
				t.Fatalf("%s: expected validation error, got nil", test.name)
			}
		})
	}

	// TemplateDir pointing to a regular file instead of directory.
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	c := config.Default()
	c.Plugins.TemplateDir = filePath
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for non-directory template_dir")
	}

	// Bad env var formats.
	badEnvs := []map[string]string{
		{"BGPSIEVE_ENABLE_PPROF": "notabool"},
		{"BGPSIEVE_UI_ENABLED": "notabool"},
		{"BGPSIEVE_PUBLIC_POLITE_MODE": "notabool"},
		{"BGPSIEVE_CACHE_TTL": "notaduration"},
		{"BGPSIEVE_CACHE_STALE_TTL": "notaduration"},
		{"BGPSIEVE_BACKENDS": "missing-equals"},
		{"BGPSIEVE_BACKENDS": ","},
		{"BGPSIEVE_RPKI_REFRESH_INTERVAL": "bad"},
		{"BGPSIEVE_RPKI_MAX_AGE": "bad"},
	}

	emptyDir := t.TempDir()
	for _, env := range badEnvs {
		if _, err := config.Load(&config.LoadOptions{
			Getenv:          mapEnv(env),
			Getwd:           func() (string, error) { return emptyDir, nil },
			UserHomeDir:     func() (string, error) { return emptyDir, nil },
			SystemConfigDir: filepath.Join(emptyDir, "etc"),
		}); err == nil {
			t.Errorf("expected error for bad env %v", env)
		}
	}
}

func TestRPKIConfigEnvAndCLI(t *testing.T) {

	t.Parallel()

	emptyDir := t.TempDir()
	cliRefresh := 5 * time.Minute
	cliMaxAge := 12 * time.Hour
	cliSLURM := "/etc/bgpsieve/local.slurm"

	cfg, err := config.Load(&config.LoadOptions{
		RPKISLURMPath:       &cliSLURM,
		RPKIRefreshInterval: &cliRefresh,
		RPKIMaxAge:          &cliMaxAge,
		Getenv: mapEnv(map[string]string{
			"BGPSIEVE_RPKI_VRPS_URL":         "https://rpki.example.net/vrps.json",
			"BGPSIEVE_RPKI_REFRESH_INTERVAL": "30m",
			"BGPSIEVE_RPKI_MAX_AGE":          "48h",
		}),
		Getwd:           func() (string, error) { return emptyDir, nil },
		UserHomeDir:     func() (string, error) { return emptyDir, nil },
		SystemConfigDir: filepath.Join(emptyDir, "etc"),
	})
	if err != nil {
		t.Fatalf("Load RPKI config: %v", err)
	}

	if !cfg.RPKI.Enabled() || cfg.RPKI.VRPsURL != "https://rpki.example.net/vrps.json" ||
		cfg.RPKI.SLURMPath != cliSLURM || cfg.RPKI.RefreshInterval != cliRefresh || cfg.RPKI.MaxAge != cliMaxAge {
		t.Fatalf("unexpected RPKI config: %+v", cfg.RPKI)
	}
}

func TestMaxPrefixesDefaultAndEnv(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name    string
		env     map[string]string
		want    int
		wantErr bool
	}{
		{name: "default", want: 500000},
		{name: "env_override", env: map[string]string{"BGPSIEVE_MAX_PREFIXES": "120000"}, want: 120000},
		{name: "env_zero_rejected", env: map[string]string{"BGPSIEVE_MAX_PREFIXES": "0"}, wantErr: true},
		{name: "env_not_a_number", env: map[string]string{"BGPSIEVE_MAX_PREFIXES": "lots"}, wantErr: true},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			dir := t.TempDir()
			cfg, err := config.Load(&config.LoadOptions{
				Getenv:          mapEnv(test.env),
				Getwd:           func() (string, error) { return dir, nil },
				UserHomeDir:     func() (string, error) { return dir, nil },
				SystemConfigDir: filepath.Join(dir, "etc"),
			})

			if test.wantErr {
				if err == nil {
					t.Fatalf("Load succeeded with max_prefixes %d, want an error", cfg.Limits.MaxPrefixes)
				}

				return
			}

			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			if cfg.Limits.MaxPrefixes != test.want {
				t.Errorf("Limits.MaxPrefixes = %d, want %d", cfg.Limits.MaxPrefixes, test.want)
			}
		})
	}
}

func TestExplicitBackendMap(t *testing.T) {

	t.Parallel()
	for _, test := range []struct {
		name, body string
		count      int
	}{
		{"omitted", "{}", 2},
		{"empty", "irrd:\n  backends: {}", 0},
		{"private", "irrd:\n  default_backend: local\n  backends:\n    local: 127.0.0.1:43", 1},
	} {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			path := filepath.Join(t.TempDir(), "server.yaml")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatal(err)
			}

			cfg, err := config.Load(&config.LoadOptions{ConfigPath: path, Getenv: mapEnv(nil)})
			if test.count == 0 {
				if err == nil {
					t.Error("empty allowlist restored public defaults")
				}

				return
			}

			if err != nil || len(cfg.IRRd.Backends) != test.count {
				t.Fatalf("backend replacement failed: %v, %v", cfg, err)
			}

			cfg.RPKI.VRPsURL = "https://validator.example/private"
			cfg.RPKI.SLURMPath = "/private/override"
			output, err := cfg.RedactedYAML()
			if err != nil || strings.Contains(string(output), "private") {
				t.Fatal("source exposed")
			}
		})
	}
}

func TestDrainBeforeShutdown(t *testing.T) {
	t.Parallel()
	cfg, err := loadDrainConfig(t, "250ms")
	if err != nil || cfg.Server.ShutdownDrain != 250*time.Millisecond {
		t.Fatal(err)
	}
	if _, err := loadDrainConfig(t, "-1s"); err == nil {
		t.Fatal("negative drain accepted")
	}
	if config.Default().Server.ShutdownDrain != 5*time.Second {
		t.Fatal("missing default drain")
	}
}

func loadDrainConfig(t *testing.T, duration string) (*config.Config, error) {
	t.Helper()
	return config.Load(&config.LoadOptions{Getenv: mapEnv(map[string]string{"BGPSIEVE_SHUTDOWN_DRAIN": duration})})
}
