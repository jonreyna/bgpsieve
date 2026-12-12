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

	"golang.org/x/time/rate"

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

	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "bgpsieved: %v\n", err)
		return 1
	}

	return 0
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {

	loadOpts, mode, err := parseDaemonFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}

		return err
	}

	if mode == modeVersion {
		//nolint:errcheck // best-effort CLI version output
		_, _ = fmt.Fprintf(
			stdout,
			"bgpsieved version %s\nBased on bgpq3 by Alexandre Snarskii <snar@snar.spb.ru> (2007-2026)\n",
			version,
		)
		return nil
	}

	loadOpts.Getenv = getenv
	cfg, err := config.Load(loadOpts)
	if err != nil {
		return err
	}

	if mode == modeValidate {
		if _, err := buildRegistry(cfg.Plugins.TemplateDir); err != nil {
			return err
		}

		//nolint:errcheck // best-effort CLI validation output
		_, _ = fmt.Fprintf(stdout, "config valid (config_source=%s)\n", cfg.Source)
		return nil
	}

	if mode == modePrint {
		out, err := cfg.RedactedYAML()
		if err != nil {
			return err
		}

		if _, err := stdout.Write(out); err != nil {
			return fmt.Errorf("write config: %w", err)
		}

		return nil
	}

	return serve(ctx, cfg, loadOpts, stderr)
}

func parseDaemonFlags(args []string, stderr io.Writer) (*config.LoadOptions, runMode, error) {

	fsVal := flag.NewFlagSet("bgpsieved", flag.ContinueOnError)
	fsVal.SetOutput(stderr)

	var (
		configPath     = fsVal.String("config", "", "path to YAML/JSON configuration file")
		validateConfig = fsVal.Bool("validate-config", false, "validate merged configuration and exit")
		printConfig    = fsVal.Bool("print-config", false, "print redacted effective YAML configuration and exit")
		showVersion    = fsVal.Bool("version", false, "print version and attribution and exit")
		listen         = fsVal.String("listen", "", "primary HTTP listen address (e.g. :8080)")
		metricsListen  = fsVal.String("metrics-listen", "", "optional internal listen address for /metrics and pprof")
		logLevel       = fsVal.String("log-level", "", "log severity (debug, info, warn, error)")
		logFormat      = fsVal.String("log-format", "", "log format (json, gcp_json, text)")
		enableUI       = fsVal.Bool("enable-ui", true, "mount embedded Web UI and /docs routes")
		templateDir    = fsVal.String("template-dir", "", "startup directory of *.tmpl vendor plugins")
		defaultBackend = fsVal.String("default-backend", "", "default allowlisted IRRd backend name")
		politeMode     = fsVal.Bool("public-polite-mode", true, "enable public IRRd politeness throttling")
		rpkiVRPsPath   = fsVal.String("rpki-vrps-path", "", "local file path to validator VRP JSON")
		rpkiVRPsURL    = fsVal.String("rpki-vrps-url", "", "allowlisted HTTP(S) URL for validator VRP JSON")
		rpkiSLURMPath  = fsVal.String("rpki-slurm-path", "", "optional RFC 8416 SLURM JSON file path")
		rpkiRefresh    = fsVal.Duration("rpki-refresh-interval", 0, "background RPKI VRP refresh interval (e.g. 15m)")
		rpkiMaxAge     = fsVal.Duration("rpki-max-age", 0, "maximum accepted RPKI VRP dataset age (e.g. 24h)")
		backends       backendFlag
	)

	fsVal.Var(&backends, "backend", "allowlisted IRRd backend as name=host[:port] (repeatable)")

	if err := fsVal.Parse(args); err != nil {
		return nil, modeServe, fmt.Errorf("parse flags: %w", err)
	}

	if fsVal.NArg() > 0 {
		return nil, modeServe, fmt.Errorf("%w: %v", errUnexpectedArgs, fsVal.Args())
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

	fsVal.Visit(func(f *flag.Flag) {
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

const (
	otelShutdownTimeout    = 5 * time.Second
	serverErrorChanCap     = 2
	initialRPKILoadTimeout = 60 * time.Second
)

var errUnexpectedArgs = errors.New("unexpected args")

func serve(ctx context.Context, cfg *config.Config, loadOpts *config.LoadOptions, logOut io.Writer) error {

	logger, levelVar, err := initServerLogger(ctx, cfg, logOut)
	if err != nil {
		return err
	}

	tracing, err := obs.NewTracing(ctx, &obs.OTelConfig{ServiceVersion: version})
	if err != nil {
		return err
	}

	baseCtx := context.WithoutCancel(ctx)
	defer func() {

		sdCtx, cancel := context.WithTimeout(baseCtx, otelShutdownTimeout)
		defer cancel()
		if sdErr := tracing.Shutdown(sdCtx); sdErr != nil {
			logger.WarnContext(sdCtx, "otel shutdown failed", slog.Any("error", sdErr))
		}
	}()

	promReg := stdprometheus.NewRegistry()
	promReg.MustRegister(
		promcollectors.NewGoCollector(),
		promcollectors.NewProcessCollector(promcollectors.ProcessCollectorOpts{}),
	)

	ready := new(atomic.Bool)

	tracer := tracing.Tracer("github.com/jonreyna/bgpsieve/cmd/bgpsieved")
	mainHandler, cleanup, err := buildMainHandler(ctx, baseCtx, cfg, promReg, levelVar, ready, tracer, logger)
	if err != nil {
		return err
	}

	defer cleanup()

	requestCtx, cancelRequests := context.WithCancel(baseCtx)
	defer cancelRequests()
	mainSrv := newHTTPServer(cfg, mainHandler)
	mainSrv.BaseContext = func(net.Listener) context.Context { return requestCtx }
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", cfg.Server.Listen, err)
	}

	var serveWG sync.WaitGroup
	defer serveWG.Wait()

	errCh := make(chan error, serverErrorChanCap)
	serveWG.Go(func() {
		if srvErr := mainSrv.Serve(listener); srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", srvErr)
		}
	})

	logger.InfoContext(ctx, "server started", slog.String("addr", listener.Addr().String()))

	metricsSrv, err := startMetricsServer(ctx, cfg, promReg, levelVar, logger, errCh, &serveWG)
	if err != nil {
		if closeErr := mainSrv.Close(); closeErr != nil {
			logger.WarnContext(baseCtx, "main server close failed", slog.Any("error", closeErr))
		}

		return err
	}

	ready.Store(true)
	return waitForShutdown(ctx, baseCtx, cfg, loadOpts, levelVar, ready, mainSrv, metricsSrv, logger, errCh)
}

func initServerLogger(ctx context.Context, cfg *config.Config, logOut io.Writer) (*slog.Logger, *slog.LevelVar, error) {

	lvl, err := obs.ParseLogLevel(cfg.Logging.Level)
	if err != nil {
		return nil, nil, err
	}

	levelVar := new(slog.LevelVar)
	levelVar.Set(lvl)

	logger, err := obs.NewLogger(logOut, cfg.Logging.Format, levelVar)
	if err != nil {
		return nil, nil, err
	}

	logger.InfoContext(ctx, "config loaded",
		slog.String("config_source", cfg.Source),
		slog.String("listen", cfg.Server.Listen),
		slog.String("log_level", cfg.Logging.Level),
		slog.String("log_format", cfg.Logging.Format),
		slog.Bool("public_polite_mode", cfg.IRRd.Polite.Enabled),
	)

	return logger, levelVar, nil
}

func buildMainHandler(
	ctx context.Context,
	baseCtx context.Context,
	cfg *config.Config,
	promReg *stdprometheus.Registry,
	levelVar *slog.LevelVar,
	ready *atomic.Bool,
	tracer trace.Tracer,
	logger *slog.Logger,
) (http.Handler, func(), error) {

	reg, err := buildRegistry(cfg.Plugins.TemplateDir)
	if err != nil {
		return nil, nil, err
	}

	svcMetrics := obs.ServiceMetricsPrometheus(promReg)
	irrdMetrics := obs.IRRdMetricsPrometheus(promReg)
	group := new(httpapi.ExpansionGroup)
	statusTracker, pool, cache, exp := buildExpanderPipeline(group, cfg, svcMetrics, irrdMetrics, tracer, logger)

	var uiHandler http.Handler
	if cfg.UI.Enabled {
		uiHandler, err = webui.NewHandler(docs.OpenAPISpec)
		if err != nil {
			if closeErr := pool.Close(); closeErr != nil {
				logger.WarnContext(baseCtx, "irrd pool close failed", slog.Any("error", closeErr))
			}

			return nil, nil, err
		}
	}

	refreshCtx, stopRefresh := context.WithCancel(ctx)
	rpkiMgr, rpkiDone := startRPKIManager(refreshCtx, cfg, svcMetrics, logger)
	cleanup := func() {

		stopRefresh()
		group.Stop()
		<-rpkiDone
		if closeErr := pool.Close(); closeErr != nil {
			logger.WarnContext(baseCtx, "irrd pool close failed", slog.Any("error", closeErr))
		}
	}

	handler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:      cfg,
		Version:     version,
		Registry:    reg,
		Expander:    exp,
		Transformer: obs.TransformerMiddlewareTrace(tracer)(bgpsieve.DefaultTransformer()),
		Renderer:    obs.RendererMiddlewareTrace(tracer)(bgpsieve.NewRenderer(reg)),
		Cache:       cache,
		Limiter: httpapi.NewIPRateLimit(
			cfg.Limits.RateLimitRPMPerIP,
			cfg.Limits.NoCacheLimitRPMPerIP,
			cfg.Limits.MaxTrackedClientIPs,
		),
		BackendStatus: statusTracker,
		RPKIStore:     rpkiMgr,
		Metrics:       svcMetrics,
		Tracer:        tracer,
		Logger:        logger,
		LevelVar:      levelVar,
		Ready:         ready,
		UIHandler:     uiHandler,
	})

	return handler, cleanup, nil
}

func buildExpanderPipeline(
	group *httpapi.ExpansionGroup,
	cfg *config.Config,
	svcMetrics *obs.ServiceMetrics,
	irrdMetrics *obs.IRRdMetrics,
	tracer trace.Tracer,
	logger *slog.Logger,
) (*httpapi.BackendStatus, *irrd.Pool, *httpapi.MemoryCache, bgpsieve.ExpanderFunc) {

	backendNames := make([]string, 0, len(cfg.IRRd.Backends))
	for name := range cfg.IRRd.Backends {
		backendNames = append(backendNames, name)
	}

	statusTracker := httpapi.NewBackendStatus(backendNames)
	pool := newIRRdPool(cfg, irrdMetrics)
	querier := buildQuerier(cfg, pool, irrdMetrics, statusTracker, tracer, logger)
	cache := httpapi.NewMemoryCache(cfg.Cache.MaxEntries, cfg.Cache.TTL, cfg.Cache.StaleTTL)

	var misses *rate.Limiter
	if polite := cfg.IRRd.Polite; polite.Enabled {
		misses = rate.NewLimiter(rate.Limit(polite.RequestsPerSecond), polite.Burst)
	}

	exp := bgpsieve.ExpanderChain(
		obs.ExpanderMiddlewareLog(logger),
		obs.ExpanderMiddlewareMetrics(svcMetrics),
		obs.ExpanderMiddlewareTrace(tracer),
		httpapi.ExpanderMiddlewareCache(cache, &httpapi.CacheMiddlewareOptions{Group: group,
			Misses:          misses,
			TTL:             cfg.Cache.TTL,
			StaleTTL:        cfg.Cache.StaleTTL,
			UpstreamTimeout: cfg.IRRd.UpstreamTimeout,
			Metrics:         svcMetrics,
			Logger:          logger,
		}),
	)(bgpsieve.NewExpander(querier))

	return statusTracker, pool, cache, exp.Expand
}

func startMetricsServer(
	ctx context.Context,
	cfg *config.Config,
	promReg *stdprometheus.Registry,
	levelVar *slog.LevelVar,
	logger *slog.Logger,
	errCh chan<- error,
	serveWG *sync.WaitGroup,
) (*http.Server, error) {

	if cfg.Server.MetricsListen == "" {
		return nil, nil //nolint:nilnil // Metrics server is optional when metrics_listen is empty.
	}

	metricsHandler := httpapi.NewAdminMetricsHandler(
		promReg, levelVar, cfg.Server.EnablePprof, cfg.Security.AdminToken, logger,
	)
	metricsSrv := newHTTPServer(cfg, metricsHandler)
	if cfg.Server.EnablePprof {
		metricsSrv.WriteTimeout = 0
	}

	mLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Server.MetricsListen)
	if err != nil {
		return nil, fmt.Errorf("metrics listen %q: %w", cfg.Server.MetricsListen, err)
	}

	serveWG.Go(func() {
		if srvErr := metricsSrv.Serve(mLn); srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("metrics server: %w", srvErr)
		}
	})

	logger.InfoContext(ctx, "metrics server started",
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
			return errors.Join(srvErr, shutdownServers(baseCtx, cfg.Server.ShutdownTimeout, mainSrv, metricsSrv, logger))

		case <-ctx.Done():
			ready.Store(false)
			time.Sleep(cfg.Server.ShutdownDrain)
			if err := shutdownServers(baseCtx, cfg.Server.ShutdownTimeout, mainSrv, metricsSrv, logger); err != nil {
				return err
			}

			logger.InfoContext(baseCtx, "server stopped")
			return nil
		}
	}
}

func newIRRdPool(cfg *config.Config, metrics *obs.IRRdMetrics) *irrd.Pool {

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
			metrics.PoolConnections.With("backend", backend, "state", "active").Set(float64(active))
			metrics.PoolConnections.With("backend", backend, "state", "idle").Set(float64(idle))
		},
		OnEvict: func(backend, reason string) {
			metrics.PoolEvictions.With("backend", backend, "reason", reason).Add(1)
		},
	})
}

func buildQuerier(
	cfg *config.Config,
	pool *irrd.Pool,
	metrics *obs.IRRdMetrics,
	tracker *httpapi.BackendStatus,
	tracer trace.Tracer,
	logger *slog.Logger,
) irrd.QuerierFunc {

	var chain []irrd.QuerierMiddleware
	chain = append(chain,
		obs.QuerierMiddlewareLog(logger),
		obs.QuerierMiddlewareMetrics(metrics),
		obs.QuerierMiddlewareTrace(tracer),
	)

	if cfg.IRRd.Polite.Enabled {
		chain = append(chain, irrd.QuerierMiddlewarePolite(irrd.PoliteConfig{
			RequestsPerSecond: cfg.IRRd.Polite.RequestsPerSecond,
			Burst:             cfg.IRRd.Polite.Burst,
			MaxConcurrent:     cfg.IRRd.Polite.MaxConcurrentPerBackend,
			FailureThreshold:  cfg.IRRd.Polite.CircuitFailureThreshold,
			OpenDuration:      cfg.IRRd.Polite.CircuitOpenDuration,
			OnThrottle: func(ctx context.Context, backend string, wait time.Duration) {

				metrics.PoliteThrottled.With("backend", backend, "reason", "rate_limit").Add(1)
				trace.SpanFromContext(ctx).AddEvent("irrd.polite.throttled", trace.WithAttributes(
					attribute.String("irrd.backend", backend),
					attribute.Int64("irrd.wait_ms", wait.Milliseconds()),
				))
			},
			OnCircuitState: func(ctx context.Context, backend string, state irrd.CircuitState) {

				metrics.CircuitBreakerState.With("backend", backend).Set(float64(state))
				tracker.SetState(backend, state)
				logger.WarnContext(ctx, "irrd circuit breaker transitioned",
					slog.String("backend", backend),
					slog.String("state", state.String()),
				)
			},
		}))
	}

	querier := irrd.QuerierChain(chain[0], chain[1:]...)(pool)
	return irrd.QuerierFunc(querier.QueryBatch)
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

func shutdownServers(
	baseCtx context.Context,
	timeout time.Duration,
	mainSrv, metricsSrv *http.Server,
	logger *slog.Logger,
) error {

	sdCtx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()
	shutdown := func(server *http.Server) error {

		if err := server.Shutdown(sdCtx); err != nil {
			logger.WarnContext(baseCtx, "server shutdown failed", slog.Any("error", err))
			return errors.Join(fmt.Errorf("server shutdown: %w", err), server.Close())
		}

		return nil
	}
	var mainErr, metricsErr error
	var group sync.WaitGroup
	group.Go(func() { mainErr = shutdown(mainSrv) })
	if metricsSrv != nil {
		group.Go(func() { metricsErr = shutdown(metricsSrv) })
	}

	group.Wait()
	return errors.Join(mainErr, metricsErr)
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
) (*httpapi.RPKIStore, <-chan struct{}) {

	mgr := httpapi.NewRPKIStore(&cfg.RPKI, &httpapi.RPKIStoreOptions{
		Metrics: metrics,
		Logger:  logger,
		Version: version,
	})

	done := make(chan struct{})
	go func() {

		defer close(done)
		if !mgr.Enabled() {
			return
		}

		initCtx, cancel := context.WithTimeout(ctx, initialRPKILoadTimeout)
		err := mgr.Refresh(initCtx)
		cancel()
		if err != nil && logger != nil {
			logger.WarnContext(ctx, "initial rpki vrps load failed", slog.Duration("refresh_interval", cfg.RPKI.RefreshInterval))
		}

		<-mgr.Start(ctx)
	}()
	return mgr, done
}
