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
	Server ServerConfig `yaml:"server"`
	// UI configures the optional embedded Web UI and documentation endpoints.
	UI UIConfig `yaml:"ui"`
	// Logging configures structured slog level and encoding format.
	Logging LoggingConfig `yaml:"logging"`
	// IRRd configures allowlisted upstream IRRd backends, pooling, and politeness.
	IRRd IRRdConfig `yaml:"irrd"`
	// Cache configures raw-expansion caching and stale-if-error retention.
	Cache CacheConfig `yaml:"cache"`
	// Limits configures per-IP rate limits and resource ceilings.
	Limits LimitsConfig `yaml:"limits"`
	// Plugins configures startup-only *.tmpl vendor plugins.
	Plugins PluginsConfig `yaml:"plugins"`
	// Security configures administrative bearer-token authentication.
	Security SecurityConfig `yaml:"security"`
	// RPKI configures server-managed VRP loading, SLURM overrides, and periodic refresh.
	RPKI RPKIConfig `yaml:"rpki"`
	// Source records the resolved config file path or "defaults" (omitted from YAML).
	Source string `yaml:"-"`
}

// Default returns a [Config] populated with safe production defaults.
func Default() *Config {

	return &Config{
		Server: ServerConfig{
			Listen: ":8080",
			TrustedProxies: TrustedProxiesConfig{
				Header: "X-Forwarded-For",
			},
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			ShutdownTimeout:   15 * time.Second,
		},
		UI: UIConfig{
			Enabled: true,
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		IRRd: IRRdConfig{
			DefaultBackend:  "ntt",
			Identify:        "bgpsieve/1.0.0 (+https://github.com/jonreyna/bgpsieve)",
			UpstreamTimeout: 30 * time.Second,
			Backends: map[string]string{
				"ntt":  "rr.ntt.net:43",
				"radb": "whois.radb.net:43",
			},
			Pool: PoolConfig{
				MaxIdlePerKey:   4,
				MaxTotalConns:   32,
				DialTimeout:     5 * time.Second,
				MaxConnLifetime: 10 * time.Minute,
			},
			Polite: PoliteConfig{
				Enabled:                 true,
				RequestsPerSecond:       5.0,
				Burst:                   10,
				MaxConcurrentPerBackend: 2,
				PipelineWindow:          64,
				CircuitFailureThreshold: 5,
				CircuitOpenDuration:     60 * time.Second,
			},
		},
		Cache: CacheConfig{
			TTL:        20 * time.Minute,
			StaleTTL:   2 * time.Hour,
			MaxEntries: 2048,
		},
		Limits: LimitsConfig{
			RateLimitRPMPerIP:        10,
			NoCacheLimitRPMPerIP:     1,
			MaxTrackedClientIPs:      10000,
			MaxObjectsPerRequest:     100,
			MaxASNsUnauth:            15000,
			MaxBatchUnauth:           10,
			MaxPrefixes:              500000,
			MaxExpandedRangePrefixes: 65536,
			MaxIRRdPayloadBytes:      33554432,
			MaxConcurrentRequests:    64,
		},
		RPKI: RPKIConfig{
			RefreshInterval: 15 * time.Minute,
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

	var o LoadOptions
	if opts != nil {
		o = *opts
	}

	getenv := o.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	cfg := Default()

	path, explicit, err := discoverPath(&o, getenv)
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

	applyCLI(cfg, &o)

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// RedactedYAML encodes c as YAML with sensitive fields replaced by REDACTED.
func (c *Config) RedactedYAML() ([]byte, error) {

	if c == nil {
		return nil, errors.New("config is nil")
	}

	cp := *c
	cp.IRRd.Backends = maps.Clone(c.IRRd.Backends)
	if cp.Security.AdminToken != "" {
		cp.Security.AdminToken = redactedValue
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&cp); err != nil {
		return nil, fmt.Errorf("encode config yaml: %w", err)
	}

	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close yaml encoder: %w", err)
	}

	return buf.Bytes(), nil
}

// Validate verifies that all configuration fields, timeouts, backend addresses,
// proxy CIDRs, and plugin directories are valid and internally consistent.
func (c *Config) Validate() error {

	if c == nil {
		return errors.New("config is nil")
	}

	if err := validateServer(&c.Server); err != nil {
		return err
	}

	if err := validateLogging(&c.Logging); err != nil {
		return err
	}

	if err := validateIRRd(&c.IRRd); err != nil {
		return err
	}

	if err := validateCache(&c.Cache); err != nil {
		return err
	}

	if err := validateLimits(&c.Limits); err != nil {
		return err
	}

	if err := validatePlugins(&c.Plugins); err != nil {
		return err
	}

	if err := validateSecurity(&c.Security); err != nil {
		return err
	}

	return validateRPKI(&c.RPKI)
}

func discoverPath(o *LoadOptions, getenv func(string) string) (path string, explicit bool, err error) {

	if p := strings.TrimSpace(o.ConfigPath); p != "" {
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

	candidates := searchCandidates(o, getenv)
	for _, cand := range candidates {
		info, statErr := os.Stat(cand)
		if statErr == nil && !info.IsDir() {
			return cand, false, nil
		}
	}

	return "", false, nil
}

func searchCandidates(o *LoadOptions, getenv func(string) string) []string {

	var candidates []string

	getwd := o.Getwd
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
		homeDir := o.UserHomeDir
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

	sysDir := o.SystemConfigDir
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
	f, err := os.Open(clean)
	if err != nil {
		return err
	}

	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if decErr := dec.Decode(dst); decErr != nil && !errors.Is(decErr, io.EOF) {
		return decErr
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

	if v := strings.TrimSpace(getenv("BGPSIEVE_CACHE_GCS_BUCKET")); v != "" {
		cfg.Cache.GCSBucket = v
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

func applyCLI(cfg *Config, o *LoadOptions) {

	if o.Listen != nil {
		cfg.Server.Listen = *o.Listen
	}

	if o.MetricsListen != nil {
		cfg.Server.MetricsListen = *o.MetricsListen
	}

	if o.LogLevel != nil {
		cfg.Logging.Level = *o.LogLevel
	}

	if o.LogFormat != nil {
		cfg.Logging.Format = *o.LogFormat
	}

	if o.EnableUI != nil {
		cfg.UI.Enabled = *o.EnableUI
	}

	if o.TemplateDir != nil {
		cfg.Plugins.TemplateDir = *o.TemplateDir
	}

	if o.DefaultBackend != nil {
		cfg.IRRd.DefaultBackend = *o.DefaultBackend
	}

	if o.PublicPoliteMode != nil {
		cfg.IRRd.Polite.Enabled = *o.PublicPoliteMode
	}

	if len(o.Backends) > 0 {
		if cfg.IRRd.Backends == nil {
			cfg.IRRd.Backends = make(map[string]string, len(o.Backends))
		}

		maps.Copy(cfg.IRRd.Backends, o.Backends)
	}

	applyRPKICLI(cfg, o)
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

func applyRPKICLI(cfg *Config, o *LoadOptions) {

	if o.RPKIVRPsPath != nil {
		cfg.RPKI.VRPsPath = *o.RPKIVRPsPath
	}

	if o.RPKIVRPsURL != nil {
		cfg.RPKI.VRPsURL = *o.RPKIVRPsURL
	}

	if o.RPKISLURMPath != nil {
		cfg.RPKI.SLURMPath = *o.RPKISLURMPath
	}

	if o.RPKIRefreshInterval != nil {
		cfg.RPKI.RefreshInterval = *o.RPKIRefreshInterval
	}

	if o.RPKIMaxAge != nil {
		cfg.RPKI.MaxAge = *o.RPKIMaxAge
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
			return nil, fmt.Errorf("invalid backend %q: expected name=host[:port]", entry)
		}

		out[name] = addr
	}

	if len(out) == 0 {
		return nil, errors.New("at least one backend entry is required")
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

func validateServer(s *ServerConfig) error {

	if strings.TrimSpace(s.Listen) == "" {
		return errors.New("server.listen must not be empty")
	}

	if _, _, err := net.SplitHostPort(strings.TrimSpace(s.Listen)); err != nil {
		return fmt.Errorf("server.listen %q: %w", s.Listen, err)
	}

	if mListen := strings.TrimSpace(s.MetricsListen); mListen != "" {
		if _, _, err := net.SplitHostPort(mListen); err != nil {
			return fmt.Errorf("server.metrics_listen %q: %w", s.MetricsListen, err)
		}
	} else if s.EnablePprof {
		return errors.New("server.enable_pprof requires server.metrics_listen to be set")
	}

	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.ShutdownTimeout <= 0 {
		return errors.New("server timeouts must all be positive")
	}

	if s.ReadHeaderTimeout > s.ReadTimeout {
		return errors.New("server.read_header_timeout must be <= server.read_timeout")
	}

	if s.HSTSMaxAge < 0 {
		return errors.New("server.hsts_max_age must not be negative")
	}

	for _, origin := range s.CORSAllowedOrigins {
		if err := validateCORSOrigin(origin); err != nil {
			return err
		}
	}

	for _, cidr := range s.TrustedProxies.CIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("server.trusted_proxies.cidrs: invalid CIDR %q: %w", cidr, err)
		}
	}

	return nil
}

func validateCORSOrigin(origin string) error {

	o := strings.TrimSpace(origin)
	if o == "" || o == "*" || strings.EqualFold(o, "null") {
		return fmt.Errorf("server.cors_allowed_origins: invalid origin %q", origin)
	}

	if strings.HasSuffix(o, "/") {
		return fmt.Errorf("server.cors_allowed_origins: origin %q must not have a trailing slash", origin)
	}

	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		return fmt.Errorf("server.cors_allowed_origins: invalid origin URL %q", origin)
	}

	return nil
}

func validateLogging(l *LoggingConfig) error {

	switch strings.ToLower(strings.TrimSpace(l.Level)) {
	case "debug", "info", "warn", "error":
		l.Level = strings.ToLower(strings.TrimSpace(l.Level))

	default:
		return fmt.Errorf("logging.level %q must be debug, info, warn, or error", l.Level)
	}

	switch strings.ToLower(strings.TrimSpace(l.Format)) {
	case "json", "gcp_json", "text":
		l.Format = strings.ToLower(strings.TrimSpace(l.Format))

	default:
		return fmt.Errorf("logging.format %q must be json, gcp_json, or text", l.Format)
	}

	return nil
}

func validateIRRd(ic *IRRdConfig) error {

	if len(ic.Backends) == 0 {
		return errors.New("irrd.backends must define at least one allowlisted backend")
	}

	if strings.TrimSpace(ic.DefaultBackend) == "" {
		return errors.New("irrd.default_backend must not be empty")
	}

	if _, ok := ic.Backends[ic.DefaultBackend]; !ok {
		return fmt.Errorf("irrd.default_backend %q is not present in irrd.backends", ic.DefaultBackend)
	}

	for name, addr := range ic.Backends {
		norm, err := irrd.NormalizeAddr(addr)
		if err != nil {
			return fmt.Errorf("irrd.backends[%q]=%q: %w", name, addr, err)
		}

		ic.Backends[name] = norm
	}

	if strings.ContainsAny(ic.Identify, "\r\n") {
		return errors.New("irrd.identify must not contain CR or LF characters")
	}

	if ic.UpstreamTimeout <= 0 {
		return errors.New("irrd.upstream_timeout must be positive")
	}

	if ic.Pool.MaxIdlePerKey <= 0 || ic.Pool.MaxTotalConns <= 0 || ic.Pool.DialTimeout <= 0 || ic.Pool.MaxConnLifetime <= 0 {
		return errors.New("irrd.pool settings must all be positive")
	}

	return validateIRRdPolite(&ic.Polite)
}

func validateIRRdPolite(p *PoliteConfig) error {

	if !p.Enabled {
		return nil
	}

	if p.RequestsPerSecond <= 0 || p.Burst <= 0 || p.MaxConcurrentPerBackend <= 0 ||
		p.PipelineWindow <= 0 || p.CircuitFailureThreshold <= 0 || p.CircuitOpenDuration <= 0 {
		return errors.New("irrd.polite settings must all be positive when enabled")
	}

	return nil
}

func validateCache(cc *CacheConfig) error {

	if cc.TTL < 0 || cc.StaleTTL < 0 {
		return errors.New("cache.ttl and cache.stale_ttl must be >= 0")
	}

	if cc.StaleTTL > 0 && cc.TTL > 0 && cc.StaleTTL < cc.TTL {
		return errors.New("cache.stale_ttl must be >= cache.ttl")
	}

	if cc.MaxEntries < 0 {
		return errors.New("cache.max_entries must be >= 0")
	}

	return nil
}

func validateLimits(lc *LimitsConfig) error {

	if lc.RateLimitRPMPerIP < 0 || lc.NoCacheLimitRPMPerIP < 0 {
		return errors.New("limits rate limits must be >= 0")
	}

	if lc.MaxTrackedClientIPs <= 0 || lc.MaxObjectsPerRequest <= 0 || lc.MaxASNsUnauth <= 0 ||
		lc.MaxBatchUnauth <= 0 || lc.MaxPrefixes <= 0 || lc.MaxExpandedRangePrefixes <= 0 || lc.MaxIRRdPayloadBytes <= 0 ||
		lc.MaxConcurrentRequests <= 0 {
		return errors.New("limits resource ceilings must all be positive")
	}

	return nil
}

func validatePlugins(pc *PluginsConfig) error {

	dir := strings.TrimSpace(pc.TemplateDir)
	if dir == "" {
		return nil
	}

	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("plugins.template_dir %q: %w", dir, err)
	}

	if !info.IsDir() {
		return fmt.Errorf("plugins.template_dir %q is not a directory", dir)
	}

	return nil
}

func validateSecurity(sc *SecurityConfig) error {

	if sc.AdminToken != "" && strings.TrimSpace(sc.AdminToken) == "" {
		return errors.New("security.admin_token must not be whitespace-only")
	}

	if strings.ContainsAny(sc.AdminToken, "\r\n") {
		return errors.New("security.admin_token must not contain CR or LF characters")
	}

	return nil
}

func validateRPKI(rc *RPKIConfig) error {

	path := strings.TrimSpace(rc.VRPsPath)
	rawURL := strings.TrimSpace(rc.VRPsURL)
	slurm := strings.TrimSpace(rc.SLURMPath)

	if path != "" && rawURL != "" {
		return errors.New("rpki.vrps_path and rpki.vrps_url are mutually exclusive")
	}

	if slurm != "" && path == "" && rawURL == "" {
		return errors.New("rpki.slurm_path requires rpki.vrps_path or rpki.vrps_url")
	}

	if rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("rpki.vrps_url %q must be a valid http or https URL", rc.VRPsURL)
		}
	}

	if rc.RefreshInterval <= 0 {
		return errors.New("rpki.refresh_interval must be positive")
	}

	if rc.MaxAge <= 0 {
		return errors.New("rpki.max_age must be positive")
	}

	if rc.MaxBytes <= 0 {
		return errors.New("rpki.max_bytes must be positive")
	}

	if rc.MaxVRPs <= 0 {
		return errors.New("rpki.max_vrps must be positive")
	}

	return nil
}
