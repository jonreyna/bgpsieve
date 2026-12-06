package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	stdprometheus "github.com/prometheus/client_golang/prometheus"
	promcollectors "github.com/prometheus/client_golang/prometheus/collectors"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/docs"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/internal/obs"
	"github.com/jonreyna/bgpsieve/internal/webui"
	"github.com/jonreyna/bgpsieve/irrd"
)

var version = "dev"

func main() {
	os.Exit(runMain())
}

func runMain() int {

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {

	loadOpts, mode, err := parseDaemonFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}

		_, _ = fmt.Fprintf(stderr, "bgpsieved: %v\n", err)
		return 1
	}

	if mode == modeVersion {
		_, _ = fmt.Fprintf(stdout, "bgpsieved version %s\nBased on bgpq3 by Alexandre Snarskii <snar@snar.spb.ru> (2007-2026)\n", version)
		return 0
	}

	loadOpts.Getenv = getenv
	cfg, err := config.Load(loadOpts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bgpsieved: %v\n", err)
		return 1
	}

	if mode == modeValidate {
		if _, err := buildRegistry(cfg.Plugins.TemplateDir); err != nil {
			_, _ = fmt.Fprintf(stderr, "bgpsieved: %v\n", err)
			return 1
		}

		_, _ = fmt.Fprintf(stdout, "config valid (config_source=%s)\n", cfg.Source)
		return 0
	}

	if mode == modePrint {
		out, err := cfg.RedactedYAML()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "bgpsieved: %v\n", err)
			return 1
		}

		if _, err := stdout.Write(out); err != nil {
			_, _ = fmt.Fprintf(stderr, "bgpsieved: write config: %v\n", err)
			return 1
		}

		return 0
	}

	if err := serve(ctx, cfg, loadOpts, stderr); err != nil {
		_, _ = fmt.Fprintf(stderr, "bgpsieved: %v\n", err)
		return 1
	}

	return 0
}

type runMode int

const (
	modeServe runMode = iota
	modeValidate
	modePrint
	modeVersion
)

func parseDaemonFlags(args []string, stderr io.Writer) (*config.LoadOptions, runMode, error) {

	fs := flag.NewFlagSet("bgpsieved", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		configPath     = fs.String("config", "", "path to YAML/JSON configuration file")
		validateConfig = fs.Bool("validate-config", false, "validate merged configuration and exit")
		printConfig    = fs.Bool("print-config", false, "print redacted effective YAML configuration and exit")
		showVersion    = fs.Bool("version", false, "print version and attribution and exit")
		listen         = fs.String("listen", "", "primary HTTP listen address (e.g. :8080)")
		metricsListen  = fs.String("metrics-listen", "", "optional internal listen address for /metrics and pprof")
		logLevel       = fs.String("log-level", "", "log severity (debug, info, warn, error)")
		logFormat      = fs.String("log-format", "", "log format (json, gcp_json, text)")
		enableUI       = fs.Bool("enable-ui", true, "mount embedded Web UI and /docs routes")
		templateDir    = fs.String("template-dir", "", "startup directory of *.tmpl vendor plugins")
		defaultBackend = fs.String("default-backend", "", "default allowlisted IRRd backend name")
		politeMode     = fs.Bool("public-polite-mode", true, "enable public IRRd politeness throttling")
		rpkiVRPsPath   = fs.String("rpki-vrps-path", "", "local file path to validator VRP JSON")
		rpkiVRPsURL    = fs.String("rpki-vrps-url", "", "allowlisted HTTP(S) URL for validator VRP JSON")
		rpkiSLURMPath  = fs.String("rpki-slurm-path", "", "optional RFC 8416 SLURM JSON file path")
		rpkiRefresh    = fs.Duration("rpki-refresh-interval", 0, "background RPKI VRP refresh interval (e.g. 15m)")
		rpkiMaxAge     = fs.Duration("rpki-max-age", 0, "maximum accepted RPKI VRP dataset age (e.g. 24h)")
		backends       backendFlag
	)

	fs.Var(&backends, "backend", "allowlisted IRRd backend as name=host[:port] (repeatable)")

	if err := fs.Parse(args); err != nil {
		return nil, modeServe, err
	}

	if fs.NArg() > 0 {
		return nil, modeServe, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	opts := &config.LoadOptions{
		ConfigPath: *configPath,
		Backends:   backends.values,
	}

	flagSet := map[string]func(){
		"listen":                func() { opts.Listen = listen },
		"metrics-listen":        func() { opts.MetricsListen = metricsListen },
		"log-level":             func() { opts.LogLevel = logLevel },
		"log-format":            func() { opts.LogFormat = logFormat },
		"enable-ui":             func() { opts.EnableUI = enableUI },
		"template-dir":          func() { opts.TemplateDir = templateDir },
		"default-backend":       func() { opts.DefaultBackend = defaultBackend },
		"public-polite-mode":    func() { opts.PublicPoliteMode = politeMode },
		"rpki-vrps-path":        func() { opts.RPKIVRPsPath = rpkiVRPsPath },
		"rpki-vrps-url":         func() { opts.RPKIVRPsURL = rpkiVRPsURL },
		"rpki-slurm-path":       func() { opts.RPKISLURMPath = rpkiSLURMPath },
		"rpki-refresh-interval": func() { opts.RPKIRefreshInterval = rpkiRefresh },
		"rpki-max-age":          func() { opts.RPKIMaxAge = rpkiMaxAge },
	}

	fs.Visit(func(f *flag.Flag) {
		if apply, ok := flagSet[f.Name]; ok {
			apply()
		}
	})

	switch {
	case *showVersion:
		return opts, modeVersion, nil

	case *validateConfig:
		return opts, modeValidate, nil

	case *printConfig:
		return opts, modePrint, nil

	default:
		return opts, modeServe, nil
	}
}

func serve(ctx context.Context, cfg *config.Config, loadOpts *config.LoadOptions, logOut io.Writer) error {

	lvl, err := obs.ParseLogLevel(cfg.Logging.Level)
	if err != nil {
		return err
	}

	levelVar := new(slog.LevelVar)
	levelVar.Set(lvl)

	logger, err := obs.NewLogger(logOut, cfg.Logging.Format, levelVar)
	if err != nil {
		return err
	}

	logger.InfoContext(ctx, "config loaded",
		slog.String("config_source", cfg.Source),
		slog.String("listen", cfg.Server.Listen),
		slog.String("log_level", cfg.Logging.Level),
		slog.String("log_format", cfg.Logging.Format),
		slog.Bool("public_polite_mode", cfg.IRRd.Polite.Enabled),
	)

	tp, shutdownOTel, err := obs.InitTracerProvider(ctx, &obs.OTelConfig{
		ServiceVersion: version,
	})

	if err != nil {
		return err
	}

	baseCtx := context.WithoutCancel(ctx)
	defer func() {
		sdCtx, cancel := context.WithTimeout(baseCtx, 5*time.Second)
		defer cancel()
		if sdErr := shutdownOTel(sdCtx); sdErr != nil {
			logger.WarnContext(sdCtx, "otel shutdown failed", slog.Any("error", sdErr))
		}
	}()

	tracer := tp.Tracer("github.com/jonreyna/bgpsieve/cmd/bgpsieved")

	reg, err := buildRegistry(cfg.Plugins.TemplateDir)
	if err != nil {
		return err
	}

	promReg := stdprometheus.NewRegistry()
	promReg.MustRegister(
		promcollectors.NewGoCollector(),
		promcollectors.NewProcessCollector(promcollectors.ProcessCollectorOpts{}),
	)

	svcMetrics := obs.NewPrometheusServiceMetrics(promReg)
	irrdMetrics := obs.NewPrometheusIRRdMetrics(promReg)

	backendNames := make([]string, 0, len(cfg.IRRd.Backends))
	for name := range cfg.IRRd.Backends {
		backendNames = append(backendNames, name)
	}

	statusTracker := httpapi.NewBackendStatusTracker(backendNames)
	pool := newIRRdPool(cfg, irrdMetrics)
	defer func() {
		if closeErr := pool.Close(); closeErr != nil {
			logger.WarnContext(baseCtx, "irrd pool close failed", slog.Any("error", closeErr))
		}
	}()

	querier := buildQuerier(cfg, pool, irrdMetrics, statusTracker, tracer, logger)
	memCache := httpapi.NewMemoryCache(cfg.Cache.MaxEntries, cfg.Cache.TTL, cfg.Cache.StaleTTL)
	var cache httpapi.RawCache = memCache
	if cfg.Cache.GCSBucket != "" {
		gcsCache := httpapi.NewGCSCache(&httpapi.GCSCacheOptions{
			Bucket: cfg.Cache.GCSBucket,
			Logger: logger,
		})

		cache = httpapi.NewLayeredCache(memCache, gcsCache)
	}

	exp := bgpsieve.ExpanderChain(
		obs.MiddlewareExpanderLog(logger),
		obs.MiddlewareExpanderMetrics(svcMetrics),
		obs.MiddlewareExpanderTrace(tracer),
		httpapi.MiddlewareExpanderCache(cache, &httpapi.CacheMiddlewareOptions{
			TTL:             cfg.Cache.TTL,
			StaleTTL:        cfg.Cache.StaleTTL,
			UpstreamTimeout: cfg.IRRd.UpstreamTimeout,
			Metrics:         svcMetrics,
			Logger:          logger,
		}),
	)(bgpsieve.NewExpander(querier))

	xform := obs.MiddlewareTransformerTrace(tracer)(bgpsieve.DefaultTransformer())
	rend := obs.MiddlewareRendererTrace(tracer)(bgpsieve.NewRenderer(reg))
	limiter := httpapi.NewPerIPLimiter(
		cfg.Limits.RateLimitRPMPerIP,
		cfg.Limits.NoCacheLimitRPMPerIP,
		cfg.Limits.MaxTrackedClientIPs,
	)

	ready := new(atomic.Bool)
	ready.Store(true)

	rpkiMgr, rpkiDone := startRPKIManager(ctx, cfg, svcMetrics, logger)
	defer func() { <-rpkiDone }()

	var uiHandler http.Handler
	if cfg.UI.Enabled {
		uiHandler = webui.NewHandler(docs.OpenAPISpec)
	}

	mainHandler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:        cfg,
		Version:       version,
		Registry:      reg,
		Expander:      exp,
		Transformer:   xform,
		Renderer:      rend,
		Cache:         cache,
		Limiter:       limiter,
		BackendStatus: statusTracker,
		RPKIManager:   rpkiMgr,
		Metrics:       svcMetrics,
		Tracer:        tracer,
		Logger:        logger,
		LevelVar:      levelVar,
		Ready:         ready,
		UIHandler:     uiHandler,
	})

	mainSrv := newHTTPServer(cfg, mainHandler)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", cfg.Server.Listen, err)
	}

	errCh := make(chan error, 2)
	go func() {
		if srvErr := mainSrv.Serve(ln); srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", srvErr)
		}
	}()

	logger.InfoContext(ctx, "server listening", slog.String("addr", ln.Addr().String()))

	metricsSrv, err := startMetricsServer(ctx, cfg, promReg, levelVar, logger, errCh)
	if err != nil {
		if closeErr := mainSrv.Close(); closeErr != nil {
			logger.WarnContext(baseCtx, "main server close failed", slog.Any("error", closeErr))
		}

		return err
	}

	return waitForShutdown(ctx, baseCtx, cfg, loadOpts, levelVar, ready, mainSrv, metricsSrv, logger, errCh)
}

func startMetricsServer(
	ctx context.Context,
	cfg *config.Config,
	promReg *stdprometheus.Registry,
	levelVar *slog.LevelVar,
	logger *slog.Logger,
	errCh chan<- error,
) (*http.Server, error) {

	if cfg.Server.MetricsListen == "" {
		return nil, nil //nolint:nilnil // Metrics server is optional when metrics_listen is empty.
	}

	metricsHandler := httpapi.NewAdminMetricsHandler(promReg, levelVar, cfg.Server.EnablePprof, logger)
	metricsSrv := newHTTPServer(cfg, metricsHandler)
	if cfg.Server.EnablePprof {
		metricsSrv.WriteTimeout = 0
	}

	mLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Server.MetricsListen)
	if err != nil {
		return nil, fmt.Errorf("metrics listen %q: %w", cfg.Server.MetricsListen, err)
	}

	go func() {
		if srvErr := metricsSrv.Serve(mLn); srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("metrics server: %w", srvErr)
		}
	}()

	logger.InfoContext(ctx, "metrics server listening",
		slog.String("addr", mLn.Addr().String()),
		slog.Bool("enable_pprof", cfg.Server.EnablePprof),
	)

	return metricsSrv, nil
}

func waitForShutdown(
	ctx, baseCtx context.Context,
	cfg *config.Config,
	loadOpts *config.LoadOptions,
	levelVar *slog.LevelVar,
	ready *atomic.Bool,
	mainSrv, metricsSrv *http.Server,
	logger *slog.Logger,
	errCh <-chan error,
) error {

	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)

	for {
		select {
		case <-sighup:
			reloadLogLevel(ctx, loadOpts, levelVar, logger)

		case srvErr := <-errCh:
			ready.Store(false)
			shutdownServers(baseCtx, cfg.Server.ShutdownTimeout, mainSrv, metricsSrv, logger)
			return srvErr

		case <-ctx.Done():
			ready.Store(false)
			shutdownServers(baseCtx, cfg.Server.ShutdownTimeout, mainSrv, metricsSrv, logger)
			logger.InfoContext(baseCtx, "server stopped")
			return nil
		}
	}
}

func newIRRdPool(cfg *config.Config, m *obs.IRRdMetrics) *irrd.Pool {

	pipelineWindow := irrd.DefaultPipelineWindow
	if cfg.IRRd.Polite.Enabled && cfg.IRRd.Polite.PipelineWindow > 0 {
		pipelineWindow = cfg.IRRd.Polite.PipelineWindow
	}

	return irrd.NewPool(&irrd.PoolConfig{
		MaxIdlePerKey:   cfg.IRRd.Pool.MaxIdlePerKey,
		MaxTotalConns:   cfg.IRRd.Pool.MaxTotalConns,
		DialTimeout:     cfg.IRRd.Pool.DialTimeout,
		IOTimeout:       cfg.IRRd.UpstreamTimeout,
		MaxConnLifetime: cfg.IRRd.Pool.MaxConnLifetime,
		PipelineWindow:  pipelineWindow,
		MaxPayloadBytes: cfg.Limits.MaxIRRdPayloadBytes,
		Identify:        cfg.IRRd.Identify,
		OnConnectionsChange: func(backend string, active, idle int) {
			m.PoolConnections.With("backend", backend, "state", "active").Set(float64(active))
			m.PoolConnections.With("backend", backend, "state", "idle").Set(float64(idle))
		},
		OnEvict: func(backend, reason string) {
			m.PoolEvictions.With("backend", backend, "reason", reason).Add(1)
		},
	})
}

func buildQuerier(
	cfg *config.Config,
	pool *irrd.Pool,
	m *obs.IRRdMetrics,
	tracker *httpapi.BackendStatusTracker,
	tracer trace.Tracer,
	logger *slog.Logger,
) irrd.Querier {

	var chain []irrd.MiddlewareQuerier
	chain = append(chain,
		obs.MiddlewareQuerierLog(logger),
		obs.MiddlewareQuerierMetrics(m),
		obs.MiddlewareQuerierTrace(tracer),
	)

	if cfg.IRRd.Polite.Enabled {
		chain = append(chain, irrd.MiddlewareQuerierPolite(irrd.PoliteConfig{
			RequestsPerSecond: cfg.IRRd.Polite.RequestsPerSecond,
			Burst:             cfg.IRRd.Polite.Burst,
			MaxConcurrent:     cfg.IRRd.Polite.MaxConcurrentPerBackend,
			FailureThreshold:  cfg.IRRd.Polite.CircuitFailureThreshold,
			OpenDuration:      cfg.IRRd.Polite.CircuitOpenDuration,
			OnThrottle: func(ctx context.Context, backend string, wait time.Duration) {
				m.PoliteThrottled.With("backend", backend, "reason", "rate_limit").Add(1)
				trace.SpanFromContext(ctx).AddEvent("irrd.polite.throttled", trace.WithAttributes(
					attribute.String("irrd.backend", backend),
					attribute.Int64("irrd.wait_ms", wait.Milliseconds()),
				))
			},
			OnCircuitState: func(ctx context.Context, backend string, state irrd.CircuitState) {
				m.CircuitBreakerState.With("backend", backend).Set(float64(state))
				tracker.SetState(backend, state)
				logger.WarnContext(ctx, "irrd circuit breaker transitioned",
					slog.String("backend", backend),
					slog.String("state", state.String()),
				)
			},
		}))
	}

	return irrd.QuerierChain(chain[0], chain[1:]...)(pool)
}

func newHTTPServer(cfg *config.Config, handler http.Handler) *http.Server {

	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout,
		ReadTimeout:       cfg.Server.ReadTimeout,
		WriteTimeout:      cfg.Server.WriteTimeout,
		IdleTimeout:       cfg.Server.IdleTimeout,
	}
}

func shutdownServers(baseCtx context.Context, timeout time.Duration, mainSrv, metricsSrv *http.Server, logger *slog.Logger) {

	sdCtx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()

	var wg sync.WaitGroup
	wg.Go(func() {
		if err := mainSrv.Shutdown(sdCtx); err != nil {
			logger.WarnContext(sdCtx, "http server shutdown failed", slog.Any("error", err))
		}
	})

	if metricsSrv != nil {
		wg.Go(func() {
			if err := metricsSrv.Shutdown(sdCtx); err != nil {
				logger.WarnContext(sdCtx, "metrics server shutdown failed", slog.Any("error", err))
			}
		})
	}

	wg.Wait()
}

func reloadLogLevel(ctx context.Context, loadOpts *config.LoadOptions, levelVar *slog.LevelVar, logger *slog.Logger) {

	reloaded, err := config.Load(loadOpts)
	if err != nil {
		logger.WarnContext(ctx, "config reload failed", slog.Any("error", err))
		return
	}

	lvl, err := obs.ParseLogLevel(reloaded.Logging.Level)
	if err != nil {
		logger.WarnContext(ctx, "config reload invalid log level", slog.Any("error", err))
		return
	}

	levelVar.Set(lvl)
	logger.InfoContext(ctx, "log level reloaded", slog.String("level", reloaded.Logging.Level))
}

func buildRegistry(templateDir string) (*format.Registry, error) {

	reg := format.DefaultRegistry()
	if templateDir == "" {
		return reg, nil
	}

	specs, err := format.LoadTemplateDir(templateDir)
	if err != nil {
		return nil, err
	}

	for i := range specs {
		if err := reg.Register(&specs[i]); err != nil {
			return nil, err
		}
	}

	return reg, nil
}

func startRPKIManager(
	ctx context.Context,
	cfg *config.Config,
	metrics *obs.ServiceMetrics,
	logger *slog.Logger,
) (*httpapi.RPKIManager, <-chan struct{}) {

	mgr := httpapi.NewRPKIManager(&cfg.RPKI, &httpapi.RPKIManagerOptions{
		Metrics: metrics,
		Logger:  logger,
		Version: version,
	})

	if mgr.Enabled() {
		initCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		if err := mgr.Refresh(initCtx); err != nil && logger != nil {
			logger.WarnContext(ctx, "initial rpki vrps load failed; background refresh will retry", slog.Any("error", err))
		}

		cancel()
	}

	done := mgr.Start(ctx)
	return mgr, done
}
