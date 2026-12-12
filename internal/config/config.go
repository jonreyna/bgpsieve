package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/rpki"
)

const (
	// DefaultSourceLabel is reported as Config.Source when no config file was loaded.
	DefaultSourceLabel = "defaults"
	redactedValue      = "REDACTED"
)

// Config holds the complete runtime configuration for cmd/bgpsieved.
type Config struct {
	// Server configures HTTP listeners, CORS, trusted proxies, and server timeouts.
	Server Server `yaml:"server"`
	// UI configures the optional embedded Web UI and documentation endpoints.
	UI UI `yaml:"ui"`
	// Logging configures structured slog level and encoding format.
	Logging Logging `yaml:"logging"`
	// IRRd configures allowlisted upstream IRRd backends, pooling, and politeness.
	IRRd IRRd `yaml:"irrd"`
	// Cache configures raw-expansion caching and stale-if-error retention.
	Cache Cache `yaml:"cache"`
	// Limits configures per-IP rate limits and resource ceilings.
	Limits Limits `yaml:"limits"`
	// Plugins configures startup-only *.tmpl vendor plugins.
	Plugins Plugins `yaml:"plugins"`
	// Security configures administrative bearer-token authentication.
	Security Security `yaml:"security"`
	// RPKI configures server-managed VRP loading, SLURM overrides, and periodic refresh.
	RPKI RPKI `yaml:"rpki"`
	// Source records the resolved config file path or "defaults" (omitted from YAML).
	Source string `yaml:"-"`
}

// ErrInvalidConfig indicates that configuration values are missing, malformed,
// or mutually inconsistent.
var ErrInvalidConfig = errors.New("invalid config")

const (
	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 15 * time.Second
	defaultWriteTimeout      = 60 * time.Second
	defaultIdleTimeout       = 120 * time.Second
	defaultShutdownDrain     = 5 * time.Second
	defaultShutdownTimeout   = 15 * time.Second

	defaultUpstreamTimeout = 30 * time.Second
	defaultMaxIdlePerKey   = 4
	defaultMaxTotalConns   = 32
	defaultDialTimeout     = 5 * time.Second
	defaultMaxConnLifetime = 10 * time.Minute

	defaultPoliteRPS           = 5.0
	defaultPoliteBurst         = 10
	defaultPoliteMaxConcurrent = 2
	defaultPipelineWindow      = 64
	defaultCircuitFailures     = 5
	defaultCircuitOpenDuration = 60 * time.Second

	defaultCacheTTL        = 20 * time.Minute
	defaultCacheStaleTTL   = 2 * time.Hour
	defaultCacheMaxEntries = 2048

	defaultRateLimitRPM          = 10
	defaultNoCacheLimitRPM       = 1
	defaultMaxTrackedClientIPs   = 10000
	defaultMaxObjectsPerRequest  = 100
	defaultMaxASNsUnauth         = 15000
	defaultMaxBatchUnauth        = 10
	defaultMaxPrefixes           = 500000
	defaultMaxExpandedRange      = 65536
	defaultMaxIRRdPayloadBytes   = 33554432
	defaultMaxConcurrentRequests = 64

	defaultRPKIRefreshInterval = 15 * time.Minute
	yamlIndentSpaces           = 2
)

// Default returns a [Config] populated with safe production defaults.
func Default() *Config {

	return &Config{
		Server: Server{
			Listen: ":8080",
			TrustedProxies: TrustedProxies{
				Header: "X-Forwarded-For",
			},
			ReadHeaderTimeout: defaultReadHeaderTimeout,
			ReadTimeout:       defaultReadTimeout,
			WriteTimeout:      defaultWriteTimeout,
			IdleTimeout:       defaultIdleTimeout,
			ShutdownTimeout:   defaultShutdownTimeout,
			ShutdownDrain:     defaultShutdownDrain,
		},
		UI: UI{
			Enabled: true,
		},
		Logging: Logging{
			Level:  "info",
			Format: "json",
		},
		IRRd: IRRd{
			DefaultBackend:  "ntt",
			Identify:        "bgpsieve (+https://github.com/jonreyna/bgpsieve)",
			UpstreamTimeout: defaultUpstreamTimeout,
			Backends: map[string]string{
				"ntt":  "rr.ntt.net:43",
				"radb": "whois.radb.net:43",
			},
			Pool: Pool{
				MaxIdlePerKey:   defaultMaxIdlePerKey,
				MaxTotalConns:   defaultMaxTotalConns,
				DialTimeout:     defaultDialTimeout,
				MaxConnLifetime: defaultMaxConnLifetime,
			},
			Polite: Polite{
				Enabled:                 true,
				RequestsPerSecond:       defaultPoliteRPS,
				Burst:                   defaultPoliteBurst,
				MaxConcurrentPerBackend: defaultPoliteMaxConcurrent,
				PipelineWindow:          defaultPipelineWindow,
				CircuitFailureThreshold: defaultCircuitFailures,
				CircuitOpenDuration:     defaultCircuitOpenDuration,
			},
		},
		Cache: Cache{
			TTL:        defaultCacheTTL,
			StaleTTL:   defaultCacheStaleTTL,
			MaxEntries: defaultCacheMaxEntries,
		},
		Limits: Limits{
			RateLimitRPMPerIP:        defaultRateLimitRPM,
			NoCacheLimitRPMPerIP:     defaultNoCacheLimitRPM,
			MaxTrackedClientIPs:      defaultMaxTrackedClientIPs,
			MaxObjectsPerRequest:     defaultMaxObjectsPerRequest,
			MaxASNsUnauth:            defaultMaxASNsUnauth,
			MaxBatchUnauth:           defaultMaxBatchUnauth,
			MaxPrefixes:              defaultMaxPrefixes,
			MaxExpandedRangePrefixes: defaultMaxExpandedRange,
			MaxIRRdPayloadBytes:      defaultMaxIRRdPayloadBytes,
			MaxConcurrentRequests:    defaultMaxConcurrentRequests,
		},
		RPKI: RPKI{
			RefreshInterval: defaultRPKIRefreshInterval,
			MaxAge:          rpki.DefaultMaxAge,
			MaxBytes:        rpki.DefaultMaxBytes,
			MaxVRPs:         rpki.DefaultMaxVRPs,
		},
		Source: DefaultSourceLabel,
	}
}

// Load discovers, decodes, merges, and validates configuration using the
// precedence chain: compiled defaults < config file < BGPSIEVE_* env (plus PORT)
// < explicit CLI overrides in opts.
func Load(opts *LoadOptions) (*Config, error) {

	var options LoadOptions
	if opts != nil {
		options = *opts
	}

	getenv := options.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	cfg := Default()

	path, explicit, err := discoverPath(&options, getenv)
	if err != nil {
		return nil, err
	}

	if path != "" {
		if err := decodeFile(path, cfg); err != nil {
			if explicit {
				return nil, fmt.Errorf("load explicit config %q: %w", path, err)
			}

			return nil, fmt.Errorf("load config %q: %w", path, err)
		}

		cfg.Source = path
	}

	if err := applyEnv(cfg, getenv); err != nil {
		return nil, err
	}

	applyCLI(cfg, &options)

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// RedactedYAML encodes c as YAML with sensitive fields replaced by REDACTED.
func (config *Config) RedactedYAML() ([]byte, error) {

	if config == nil {
		return nil, fmt.Errorf("%w: config is nil", ErrInvalidConfig)
	}

	cloned := *config
	cloned.IRRd.Backends = maps.Clone(config.IRRd.Backends)
	for _, location := range []*string{&cloned.RPKI.VRPsPath, &cloned.RPKI.VRPsURL, &cloned.RPKI.SLURMPath} {
		if *location != "" {
			*location = redactedValue
		}
	}
	if cloned.Security.AdminToken != "" {
		cloned.Security.AdminToken = redactedValue
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(yamlIndentSpaces)
	if err := enc.Encode(&cloned); err != nil {
		return nil, fmt.Errorf("encode config yaml: %w", err)
	}

	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close yaml encoder: %w", err)
	}

	return buf.Bytes(), nil
}

// Validate verifies that all configuration fields, timeouts, backend addresses,
// proxy CIDRs, and plugin directories are valid and internally consistent.
func (config *Config) Validate() error {

	if config == nil {
		return fmt.Errorf("%w: config is nil", ErrInvalidConfig)
	}

	if err := validateServer(&config.Server); err != nil {
		return err
	}

	if err := validateLogging(&config.Logging); err != nil {
		return err
	}

	if err := validateIRRd(&config.IRRd); err != nil {
		return err
	}

	if err := validateCache(&config.Cache); err != nil {
		return err
	}

	if err := validateLimits(&config.Limits); err != nil {
		return err
	}

	if err := validatePlugins(&config.Plugins); err != nil {
		return err
	}

	if err := validateSecurity(&config.Security); err != nil {
		return err
	}

	return validateRPKI(&config.RPKI)
}

func discoverPath(options *LoadOptions, getenv func(string) string) (string, bool, error) {

	if p := strings.TrimSpace(options.ConfigPath); p != "" {
		if _, statErr := os.Stat(p); statErr != nil {
			return "", true, fmt.Errorf("config file %q: %w", p, statErr)
		}

		return p, true, nil
	}

	if p := strings.TrimSpace(getenv("BGPSIEVE_CONFIG")); p != "" {
		if _, statErr := os.Stat(p); statErr != nil {
			return "", true, fmt.Errorf("BGPSIEVE_CONFIG file %q: %w", p, statErr)
		}

		return p, true, nil
	}

	candidates := searchCandidates(options, getenv)
	for _, cand := range candidates {
		info, statErr := os.Stat(cand)
		if statErr == nil && !info.IsDir() {
			return cand, false, nil
		}
	}

	return "", false, nil
}

func searchCandidates(options *LoadOptions, getenv func(string) string) []string {

	var candidates []string

	getwd := options.Getwd
	if getwd == nil {
		getwd = os.Getwd
	}

	if wd, err := getwd(); err == nil && wd != "" {
		candidates = append(candidates,
			filepath.Join(wd, "bgpsieved.yaml"),
			filepath.Join(wd, "bgpsieved.yml"),
		)
	}

	if xdg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdg != "" {
		candidates = append(candidates,
			filepath.Join(xdg, "bgpsieve", "bgpsieved.yaml"),
			filepath.Join(xdg, "bgpsieve", "bgpsieved.yml"),
		)
	} else {
		homeDir := options.UserHomeDir
		if homeDir == nil {
			homeDir = os.UserHomeDir
		}

		if home, err := homeDir(); err == nil && home != "" {
			candidates = append(candidates,
				filepath.Join(home, ".config", "bgpsieve", "bgpsieved.yaml"),
				filepath.Join(home, ".config", "bgpsieve", "bgpsieved.yml"),
			)
		}
	}

	sysDir := options.SystemConfigDir
	if sysDir == "" {
		sysDir = "/etc/bgpsieve"
	}

	candidates = append(candidates,
		filepath.Join(sysDir, "bgpsieved.yaml"),
		filepath.Join(sysDir, "bgpsieved.yml"),
	)

	return candidates
}

func decodeFile(path string, dst *Config) (err error) {

	clean := filepath.Clean(path)
	file, err := os.Open(clean)
	if err != nil {
		return fmt.Errorf("open config file %q: %w", clean, err)
	}

	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	defaults := dst.IRRd.Backends
	dst.IRRd.Backends = nil
	dec := yaml.NewDecoder(file)
	dec.KnownFields(true)
	if decErr := dec.Decode(dst); decErr != nil && !errors.Is(decErr, io.EOF) {
		return fmt.Errorf("decode config yaml: %w", decErr)
	}

	if dst.IRRd.Backends == nil {
		dst.IRRd.Backends = defaults
	}

	return nil
}

func applyEnv(cfg *Config, getenv func(string) string) error {

	if err := applyServerAndLogEnv(cfg, getenv); err != nil {
		return err
	}

	if err := applyIRRdAndCacheEnv(cfg, getenv); err != nil {
		return err
	}

	if err := applyLimitsEnv(cfg, getenv); err != nil {
		return err
	}

	return applyRPKIEnv(cfg, getenv)
}

func applyServerAndLogEnv(cfg *Config, getenv func(string) string) error {

	if err := parseDurationEnv(getenv, "BGPSIEVE_SHUTDOWN_DRAIN", &cfg.Server.ShutdownDrain); err != nil {
		return err
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_LISTEN")); v != "" {
		cfg.Server.Listen = v
	} else if port := strings.TrimSpace(getenv("PORT")); port != "" {
		cfg.Server.Listen = ":" + port
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_METRICS_LISTEN")); v != "" {
		cfg.Server.MetricsListen = v
	}

	if err := parseBoolEnv(getenv, "BGPSIEVE_ENABLE_PPROF", &cfg.Server.EnablePprof); err != nil {
		return err
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_CORS_ALLOWED_ORIGINS")); v != "" {
		cfg.Server.CORSAllowedOrigins = splitCSV(v)
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_TRUSTED_PROXY_HEADER")); v != "" {
		cfg.Server.TrustedProxies.Header = v
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_TRUSTED_PROXY_CIDRS")); v != "" {
		cfg.Server.TrustedProxies.CIDRs = splitCSV(v)
	}

	if err := parseBoolEnv(getenv, "BGPSIEVE_UI_ENABLED", &cfg.UI.Enabled); err != nil {
		return err
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_LOG_LEVEL")); v != "" {
		cfg.Logging.Level = v
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_LOG_FORMAT")); v != "" {
		cfg.Logging.Format = v
	}

	return nil
}

func applyIRRdAndCacheEnv(cfg *Config, getenv func(string) string) error {

	if v := strings.TrimSpace(getenv("BGPSIEVE_DEFAULT_BACKEND")); v != "" {
		cfg.IRRd.DefaultBackend = v
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_IRRD_IDENTIFY")); v != "" {
		cfg.IRRd.Identify = v
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_BACKENDS")); v != "" {
		backends, err := ParseBackendsSpec(v)
		if err != nil {
			return fmt.Errorf("BGPSIEVE_BACKENDS: %w", err)
		}

		cfg.IRRd.Backends = backends
	}

	if err := parseBoolEnv(getenv, "BGPSIEVE_PUBLIC_POLITE_MODE", &cfg.IRRd.Polite.Enabled); err != nil {
		return err
	}

	if err := parseDurationEnv(getenv, "BGPSIEVE_IRRD_UPSTREAM_TIMEOUT", &cfg.IRRd.UpstreamTimeout); err != nil {
		return err
	}

	if err := parseDurationEnv(getenv, "BGPSIEVE_CACHE_TTL", &cfg.Cache.TTL); err != nil {
		return err
	}

	if err := parseDurationEnv(getenv, "BGPSIEVE_CACHE_STALE_TTL", &cfg.Cache.StaleTTL); err != nil {
		return err
	}

	if err := parseIntEnv(getenv, "BGPSIEVE_CACHE_MAX_ENTRIES", &cfg.Cache.MaxEntries); err != nil {
		return err
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_TEMPLATE_DIR")); v != "" {
		cfg.Plugins.TemplateDir = v
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_ADMIN_TOKEN")); v != "" {
		cfg.Security.AdminToken = v
	}

	return nil
}

// applyLimitsEnv reads the BGPSIEVE_* integer overrides for cfg.Limits.
func applyLimitsEnv(cfg *Config, getenv func(string) string) error {

	limits := []struct {
		name string
		dst  *int
	}{
		{"BGPSIEVE_RATE_LIMIT_RPM_PER_IP", &cfg.Limits.RateLimitRPMPerIP},
		{"BGPSIEVE_NOCACHE_LIMIT_RPM_PER_IP", &cfg.Limits.NoCacheLimitRPMPerIP},
		{"BGPSIEVE_MAX_CONCURRENT_REQUESTS", &cfg.Limits.MaxConcurrentRequests},
		{"BGPSIEVE_MAX_ASNS_UNAUTH", &cfg.Limits.MaxASNsUnauth},
		{"BGPSIEVE_MAX_BATCH_UNAUTH", &cfg.Limits.MaxBatchUnauth},
		{"BGPSIEVE_MAX_PREFIXES", &cfg.Limits.MaxPrefixes},
	}

	for _, l := range limits {
		if err := parseIntEnv(getenv, l.name, l.dst); err != nil {
			return err
		}
	}

	return nil
}

func applyCLI(cfg *Config, options *LoadOptions) {

	if options.Listen != nil {
		cfg.Server.Listen = *options.Listen
	}

	if options.MetricsListen != nil {
		cfg.Server.MetricsListen = *options.MetricsListen
	}

	if options.LogLevel != nil {
		cfg.Logging.Level = *options.LogLevel
	}

	if options.LogFormat != nil {
		cfg.Logging.Format = *options.LogFormat
	}

	if options.EnableUI != nil {
		cfg.UI.Enabled = *options.EnableUI
	}

	if options.TemplateDir != nil {
		cfg.Plugins.TemplateDir = *options.TemplateDir
	}

	if options.DefaultBackend != nil {
		cfg.IRRd.DefaultBackend = *options.DefaultBackend
	}

	if options.PublicPoliteMode != nil {
		cfg.IRRd.Polite.Enabled = *options.PublicPoliteMode
	}

	if len(options.Backends) > 0 {
		if cfg.IRRd.Backends == nil {
			cfg.IRRd.Backends = make(map[string]string, len(options.Backends))
		}

		maps.Copy(cfg.IRRd.Backends, options.Backends)
	}

	applyRPKICLI(cfg, options)
}

func applyRPKIEnv(cfg *Config, getenv func(string) string) error {

	if v := strings.TrimSpace(getenv("BGPSIEVE_RPKI_VRPS_PATH")); v != "" {
		cfg.RPKI.VRPsPath = v
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_RPKI_VRPS_URL")); v != "" {
		cfg.RPKI.VRPsURL = v
	}

	if v := strings.TrimSpace(getenv("BGPSIEVE_RPKI_SLURM_PATH")); v != "" {
		cfg.RPKI.SLURMPath = v
	}

	if err := parseDurationEnv(getenv, "BGPSIEVE_RPKI_REFRESH_INTERVAL", &cfg.RPKI.RefreshInterval); err != nil {
		return err
	}

	return parseDurationEnv(getenv, "BGPSIEVE_RPKI_MAX_AGE", &cfg.RPKI.MaxAge)
}

func applyRPKICLI(cfg *Config, options *LoadOptions) {

	if options.RPKIVRPsPath != nil {
		cfg.RPKI.VRPsPath = *options.RPKIVRPsPath
	}

	if options.RPKIVRPsURL != nil {
		cfg.RPKI.VRPsURL = *options.RPKIVRPsURL
	}

	if options.RPKISLURMPath != nil {
		cfg.RPKI.SLURMPath = *options.RPKISLURMPath
	}

	if options.RPKIRefreshInterval != nil {
		cfg.RPKI.RefreshInterval = *options.RPKIRefreshInterval
	}

	if options.RPKIMaxAge != nil {
		cfg.RPKI.MaxAge = *options.RPKIMaxAge
	}
}

// ParseBackendsSpec parses a comma-separated list of "name=host[:port]" backend
// definitions (used by BGPSIEVE_BACKENDS and --backend flags).
func ParseBackendsSpec(raw string) (map[string]string, error) {

	out := make(map[string]string)
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		name, addr, ok := strings.Cut(entry, "=")
		name = strings.TrimSpace(name)
		addr = strings.TrimSpace(addr)
		if !ok || name == "" || addr == "" {
			return nil, fmt.Errorf("%w: invalid backend %q: expected name=host[:port]", ErrInvalidConfig, entry)
		}

		out[name] = addr
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one backend entry is required", ErrInvalidConfig)
	}

	return out, nil
}

func parseBoolEnv(getenv func(string) string, key string, dst *bool) error {

	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil
	}

	v, err := strconv.ParseBool(raw)
	if err != nil {
		return fmt.Errorf("%s=%q: %w", key, raw, err)
	}

	*dst = v
	return nil
}

func parseDurationEnv(getenv func(string) string, key string, dst *time.Duration) error {

	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil
	}

	d, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("%s=%q: %w", key, raw, err)
	}

	*dst = d
	return nil
}

func parseIntEnv(getenv func(string) string, key string, dst *int) error {

	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil
	}

	n, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("%s=%q: %w", key, raw, err)
	}

	*dst = n
	return nil
}

func splitCSV(raw string) []string {

	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}

	return out
}

func validateServer(server *Server) error {

	if strings.TrimSpace(server.Listen) == "" {
		return fmt.Errorf("%w: server.listen must not be empty", ErrInvalidConfig)
	}

	if _, _, err := net.SplitHostPort(strings.TrimSpace(server.Listen)); err != nil {
		return fmt.Errorf("server.listen %q: %w", server.Listen, err)
	}

	if mListen := strings.TrimSpace(server.MetricsListen); mListen != "" {
		if _, _, err := net.SplitHostPort(mListen); err != nil {
			return fmt.Errorf("server.metrics_listen %q: %w", server.MetricsListen, err)
		}
	} else if server.EnablePprof {
		return fmt.Errorf("%w: server.enable_pprof requires server.metrics_listen to be set", ErrInvalidConfig)
	}

	if server.ReadHeaderTimeout <= 0 || server.ReadTimeout <= 0 || server.WriteTimeout <= 0 ||
		server.IdleTimeout <= 0 || server.ShutdownTimeout <= 0 {
		return fmt.Errorf("%w: server timeouts must all be positive", ErrInvalidConfig)
	}

	if server.ReadHeaderTimeout > server.ReadTimeout {
		return fmt.Errorf("%w: server.read_header_timeout must be <= server.read_timeout", ErrInvalidConfig)
	}

	if server.ShutdownDrain < 0 {
		return fmt.Errorf("%w: server.shutdown_drain cannot be negative", ErrInvalidConfig)
	}

	if server.HSTSMaxAge < 0 {
		return fmt.Errorf("%w: server.hsts_max_age must not be negative", ErrInvalidConfig)
	}

	for _, origin := range server.CORSAllowedOrigins {
		if err := validateCORSOrigin(origin); err != nil {
			return err
		}
	}

	for _, cidr := range server.TrustedProxies.CIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("server.trusted_proxies.cidrs: invalid CIDR %q: %w", cidr, err)
		}
	}

	return nil
}

func validateCORSOrigin(origin string) error {

	options := strings.TrimSpace(origin)
	if options == "" || options == "*" || strings.EqualFold(options, "null") {
		return fmt.Errorf("%w: server.cors_allowed_origins: invalid origin %q", ErrInvalidConfig, origin)
	}

	if strings.HasSuffix(options, "/") {
		return fmt.Errorf(
			"%w: server.cors_allowed_origins: origin %q must not have a trailing slash", ErrInvalidConfig, origin,
		)
	}

	u, err := url.Parse(options)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		return fmt.Errorf("%w: server.cors_allowed_origins: invalid origin URL %q", ErrInvalidConfig, origin)
	}

	return nil
}

func validateLogging(limit *Logging) error {

	switch strings.ToLower(strings.TrimSpace(limit.Level)) {
	case "debug", "info", "warn", "error":
		limit.Level = strings.ToLower(strings.TrimSpace(limit.Level))

	default:
		return fmt.Errorf("%w: logging.level %q must be debug, info, warn, or error", ErrInvalidConfig, limit.Level)
	}

	switch strings.ToLower(strings.TrimSpace(limit.Format)) {
	case "json", "gcp_json", "text":
		limit.Format = strings.ToLower(strings.TrimSpace(limit.Format))

	default:
		return fmt.Errorf("%w: logging.format %q must be json, gcp_json, or text", ErrInvalidConfig, limit.Format)
	}

	return nil
}

func validateIRRd(icVal *IRRd) error {

	if len(icVal.Backends) == 0 {
		return fmt.Errorf("%w: irrd.backends must define at least one allowlisted backend", ErrInvalidConfig)
	}

	if strings.TrimSpace(icVal.DefaultBackend) == "" {
		return fmt.Errorf("%w: irrd.default_backend must not be empty", ErrInvalidConfig)
	}

	if _, ok := icVal.Backends[icVal.DefaultBackend]; !ok {
		return fmt.Errorf(
			"%w: irrd.default_backend %q is not present in irrd.backends", ErrInvalidConfig, icVal.DefaultBackend,
		)
	}

	for name, addr := range icVal.Backends {
		norm, err := irrd.NormalizeAddr(addr)
		if err != nil {
			return fmt.Errorf("irrd.backends[%q]=%q: %w", name, addr, err)
		}

		icVal.Backends[name] = norm
	}

	if strings.ContainsAny(icVal.Identify, "\r\n") {
		return fmt.Errorf("%w: irrd.identify must not contain CR or LF characters", ErrInvalidConfig)
	}

	if icVal.UpstreamTimeout <= 0 {
		return fmt.Errorf("%w: irrd.upstream_timeout must be positive", ErrInvalidConfig)
	}

	if icVal.Pool.MaxIdlePerKey <= 0 || icVal.Pool.MaxTotalConns <= 0 ||
		icVal.Pool.DialTimeout <= 0 || icVal.Pool.MaxConnLifetime <= 0 {
		return fmt.Errorf("%w: irrd.pool settings must all be positive", ErrInvalidConfig)
	}

	return validateIRRdPolite(&icVal.Polite)
}

func validateIRRdPolite(prefix *Polite) error {

	if !prefix.Enabled {
		return nil
	}

	if prefix.RequestsPerSecond <= 0 || prefix.Burst <= 0 || prefix.MaxConcurrentPerBackend <= 0 ||
		prefix.PipelineWindow <= 0 || prefix.CircuitFailureThreshold <= 0 || prefix.CircuitOpenDuration <= 0 {
		return fmt.Errorf("%w: irrd.polite settings must all be positive when enabled", ErrInvalidConfig)
	}

	return nil
}

func validateCache(ccVal *Cache) error {

	if ccVal.TTL < 0 || ccVal.StaleTTL < 0 {
		return fmt.Errorf("%w: cache.ttl and cache.stale_ttl must be >= 0", ErrInvalidConfig)
	}

	if ccVal.StaleTTL > 0 && ccVal.TTL > 0 && ccVal.StaleTTL < ccVal.TTL {
		return fmt.Errorf("%w: cache.stale_ttl must be >= cache.ttl", ErrInvalidConfig)
	}

	if ccVal.MaxEntries < 0 {
		return fmt.Errorf("%w: cache.max_entries must be >= 0", ErrInvalidConfig)
	}

	return nil
}

func validateLimits(lcVal *Limits) error {

	if lcVal.RateLimitRPMPerIP < 0 || lcVal.NoCacheLimitRPMPerIP < 0 {
		return fmt.Errorf("%w: limits rate limits must be >= 0", ErrInvalidConfig)
	}

	if lcVal.MaxTrackedClientIPs <= 0 || lcVal.MaxObjectsPerRequest <= 0 || lcVal.MaxASNsUnauth <= 0 ||
		lcVal.MaxBatchUnauth <= 0 || lcVal.MaxPrefixes <= 0 || lcVal.MaxExpandedRangePrefixes <= 0 ||
		lcVal.MaxIRRdPayloadBytes <= 0 || lcVal.MaxConcurrentRequests <= 0 {
		return fmt.Errorf("%w: limits resource ceilings must all be positive", ErrInvalidConfig)
	}

	return nil
}

func validatePlugins(pc *Plugins) error {

	dir := strings.TrimSpace(pc.TemplateDir)
	if dir == "" {
		return nil
	}

	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("plugins.template_dir %q: %w", dir, err)
	}

	if !info.IsDir() {
		return fmt.Errorf("%w: plugins.template_dir %q is not a directory", ErrInvalidConfig, dir)
	}

	return nil
}

func validateSecurity(spanCtx *Security) error {

	const minimumToken = 32
	if spanCtx.AdminToken != "" && len(strings.TrimSpace(spanCtx.AdminToken)) < minimumToken {
		return fmt.Errorf("%w: admin token requires at least 32 bytes", ErrInvalidConfig)
	}

	if spanCtx.AdminToken != "" && strings.TrimSpace(spanCtx.AdminToken) == "" {
		return fmt.Errorf("%w: security.admin_token must not be whitespace-only", ErrInvalidConfig)
	}

	if strings.ContainsAny(spanCtx.AdminToken, "\r\n") {
		return fmt.Errorf("%w: security.admin_token must not contain CR or LF characters", ErrInvalidConfig)
	}

	return nil
}

func validateRPKI(record *RPKI) error {

	path := strings.TrimSpace(record.VRPsPath)
	rawURL := strings.TrimSpace(record.VRPsURL)
	slurm := strings.TrimSpace(record.SLURMPath)

	if path != "" && rawURL != "" {
		return fmt.Errorf("%w: rpki.vrps_path and rpki.vrps_url are mutually exclusive", ErrInvalidConfig)
	}

	if slurm != "" && path == "" && rawURL == "" {
		return fmt.Errorf("%w: rpki.slurm_path requires rpki.vrps_path or rpki.vrps_url", ErrInvalidConfig)
	}

	if rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "https" &&
			(parsed.Scheme != "http" || !net.ParseIP(parsed.Hostname()).IsLoopback())) {
			return fmt.Errorf("%w: rpki.vrps_url requires HTTPS except on loopback", ErrInvalidConfig)
		}
	}

	if record.RefreshInterval <= 0 {
		return fmt.Errorf("%w: rpki.refresh_interval must be positive", ErrInvalidConfig)
	}

	if record.MaxAge <= 0 {
		return fmt.Errorf("%w: rpki.max_age must be positive", ErrInvalidConfig)
	}

	if record.MaxBytes <= 0 {
		return fmt.Errorf("%w: rpki.max_bytes must be positive", ErrInvalidConfig)
	}

	if record.MaxVRPs <= 0 {
		return fmt.Errorf("%w: rpki.max_vrps must be positive", ErrInvalidConfig)
	}

	return nil
}
