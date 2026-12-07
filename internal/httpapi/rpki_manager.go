package httpapi

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/obs"
	"github.com/jonreyna/bgpsieve/rpki"
)

const defaultRPKIHTTPTimeout = 60 * time.Second

// RPKIManager loads, refreshes, and atomically swaps the server-managed
// [*rpki.Table] for bgpsieved.
//
// Concurrent HTTP requests read the active table lock-free via [RPKIManager.Table]
// and never observe a partially loaded VRP dataset. Failed refreshes retain the
// last known-good table until its age exceeds the configured max_age.
type RPKIManager struct {
	cfg        config.RPKIConfig
	client     *http.Client
	metrics    *obs.ServiceMetrics
	logger     *slog.Logger
	version    string
	now        func() time.Time
	current    atomic.Pointer[rpki.Table]
	revision   atomic.Uint64
	mu         sync.RWMutex
	refreshOK  int64
	refreshErr int64
}

// NewRPKIManager constructs an [*RPKIManager] for cfg.
// Call [RPKIManager.Refresh] once at startup and optionally [RPKIManager.Start]
// to run periodic background refreshes.
func NewRPKIManager(cfg *config.RPKIConfig, opts *RPKIManagerOptions) *RPKIManager {

	var c config.RPKIConfig
	if cfg != nil {
		c = *cfg
	}

	var o RPKIManagerOptions
	if opts != nil {
		o = *opts
	}

	client := o.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultRPKIHTTPTimeout}
	}

	nowFn := o.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	ver := o.Version
	if ver == "" {
		ver = "dev"
	}

	return &RPKIManager{
		cfg:     c,
		client:  client,
		metrics: o.Metrics,
		logger:  o.Logger,
		version: ver,
		now:     nowFn,
	}
}

// Enabled reports whether a VRP file path or URL is configured.
func (m *RPKIManager) Enabled() bool {
	return m != nil && m.cfg.Enabled()
}

// Refresh loads the configured VRP source (and optional SLURM file) and swaps
// the active table atomically on success. On error, the previously loaded table
// remains active.
func (m *RPKIManager) Refresh(ctx context.Context) error {

	if !m.Enabled() {
		return nil
	}

	tbl, err := m.loadTable(ctx)
	if err != nil {
		m.recordRefreshError(ctx, err)
		return err
	}

	m.current.Store(tbl)
	rev := m.revision.Add(1)
	m.recordRefreshSuccess(ctx, tbl, rev)
	return nil
}

// Start launches the background refresh loop on cfg.RefreshInterval until ctx
// is canceled, returning a channel closed when the loop exits.
func (m *RPKIManager) Start(ctx context.Context) <-chan struct{} {

	done := make(chan struct{})
	if !m.Enabled() || m.cfg.RefreshInterval <= 0 {
		close(done)
		return done
	}

	go func() {
		defer close(done)

		ticker := time.NewTicker(m.cfg.RefreshInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return

			case <-ticker.C:
				refreshCtx, cancel := context.WithTimeout(ctx, defaultRPKIHTTPTimeout)
				if err := m.Refresh(refreshCtx); err != nil && m.logger != nil {
					m.logger.DebugContext(ctx, "background rpki refresh returned error", slog.Any("error", err))
				}

				cancel()
			}
		}
	}()

	return done
}

// Table returns the active [*rpki.Table] and its monotonic revision number.
//
// If RPKI is disabled, Table returns (nil, 0, nil). If RPKI is enabled but no
// table has loaded yet or the active dataset exceeds max_age, Table returns
// [rpki.ErrStaleData].
func (m *RPKIManager) Table() (*rpki.Table, uint64, error) {

	if !m.Enabled() {
		return nil, 0, nil
	}

	tbl := m.current.Load()
	if tbl == nil {
		return nil, 0, fmt.Errorf("%w: no VRP dataset loaded", rpki.ErrStaleData)
	}

	now := m.now()
	m.updateAgeGauge(tbl, now)

	if err := tbl.CheckFreshness(now, m.cfg.MaxAge); err != nil {
		return nil, 0, err
	}

	return tbl, m.revision.Load(), nil
}

// Status returns a privacy-safe snapshot of the RPKI table state for GET /v1/rpki
// and GET /v1/status.
func (m *RPKIManager) Status() RPKIStatus {

	if m == nil {
		return RPKIStatus{SourceType: "none"}
	}

	st := RPKIStatus{
		Enabled:       m.cfg.Enabled(),
		SourceType:    m.sourceType(),
		MaxAgeSeconds: int64(m.cfg.MaxAge.Seconds()),
	}

	m.mu.RLock()
	st.RefreshCount = m.refreshOK
	st.RefreshErrors = m.refreshErr
	m.mu.RUnlock()

	if !st.Enabled {
		return st
	}

	tbl := m.current.Load()
	if tbl == nil {
		st.Stale = true
		return st
	}

	now := m.now()
	meta := tbl.Metadata()
	st.Loaded = true
	st.VRPCount = tbl.Len()
	st.MalformedCount = meta.Malformed
	st.SLURMFiltered = meta.SLURMFiltered
	st.SLURMAdded = meta.SLURMAdded

	if !meta.GeneratedAt.IsZero() {
		t := meta.GeneratedAt.UTC()
		st.GeneratedAt = &t
	}

	if !meta.LoadedAt.IsZero() {
		t := meta.LoadedAt.UTC()
		st.LoadedAt = &t
	}

	if ts := meta.EffectiveTimestamp(); !ts.IsZero() {
		age := max(now.Sub(ts).Seconds(), 0)
		st.AgeSeconds = &age
		if m.metrics != nil && m.metrics.RPKIAgeSeconds != nil {
			m.metrics.RPKIAgeSeconds.Set(age)
		}
	}

	st.Stale = tbl.CheckFreshness(now, m.cfg.MaxAge) != nil
	return st
}

func (m *RPKIManager) loadTable(ctx context.Context) (*rpki.Table, error) {

	loadOpts := &rpki.LoadOptions{
		MaxAge:   m.cfg.MaxAge,
		MaxBytes: m.cfg.MaxBytes,
		MaxVRPs:  m.cfg.MaxVRPs,
		Now:      m.now,
	}

	var (
		tbl *rpki.Table
		err error
	)

	if strings.TrimSpace(m.cfg.VRPsURL) != "" {
		loadOpts.Source = "url"
		tbl, err = m.fetchURL(ctx, strings.TrimSpace(m.cfg.VRPsURL), loadOpts)
	} else {
		loadOpts.Source = "file"
		tbl, err = rpki.LoadFile(ctx, strings.TrimSpace(m.cfg.VRPsPath), loadOpts)
	}

	if err != nil {
		return nil, err
	}

	if slurmPath := strings.TrimSpace(m.cfg.SLURMPath); slurmPath != "" {
		s, sErr := rpki.LoadSLURMFile(ctx, slurmPath, m.cfg.MaxBytes)
		if sErr != nil {
			return nil, sErr
		}

		tbl = rpki.ApplySLURM(tbl, s)
	}

	return tbl, nil
}

func (m *RPKIManager) fetchURL(ctx context.Context, rawURL string, opts *rpki.LoadOptions) (tbl *rpki.Table, err error) {

	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid configured rpki.vrps_url %q", rawURL)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build RPKI request: %w", err)
	}

	req.Header.Set("User-Agent", "bgpsieved/"+m.version)

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch configured RPKI VRPs: %w", err)
	}

	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close RPKI VRP response: %w", closeErr)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch configured RPKI VRPs: unexpected HTTP status %d", resp.StatusCode)
	}

	if lastModified, parseErr := http.ParseTime(resp.Header.Get("Last-Modified")); parseErr == nil {
		opts.FallbackTimestamp = lastModified
	}

	return rpki.LoadJSON(resp.Body, opts)
}

func (m *RPKIManager) recordRefreshSuccess(ctx context.Context, tbl *rpki.Table, rev uint64) {

	m.mu.Lock()
	m.refreshOK++
	m.mu.Unlock()

	now := m.now()
	if m.metrics != nil {
		if m.metrics.RPKIVRPs != nil {
			m.metrics.RPKIVRPs.Set(float64(tbl.Len()))
		}

		if m.metrics.RPKIRefreshTotal != nil {
			m.metrics.RPKIRefreshTotal.With("result", "ok").Add(1)
		}
	}

	m.updateAgeGauge(tbl, now)

	if m.logger != nil {
		meta := tbl.Metadata()
		m.logger.InfoContext(ctx, "rpki vrps refreshed",
			slog.String("source_type", m.sourceType()),
			slog.Uint64("revision", rev),
			slog.Int("vrp_count", tbl.Len()),
			slog.Int("malformed_count", meta.Malformed),
			slog.Int("slurm_filtered", meta.SLURMFiltered),
			slog.Int("slurm_added", meta.SLURMAdded),
		)
	}
}

func (m *RPKIManager) recordRefreshError(ctx context.Context, err error) {

	m.mu.Lock()
	m.refreshErr++
	m.mu.Unlock()

	if m.metrics != nil && m.metrics.RPKIRefreshTotal != nil {
		m.metrics.RPKIRefreshTotal.With("result", "error").Add(1)
	}

	if tbl := m.current.Load(); tbl != nil {
		m.updateAgeGauge(tbl, m.now())
	}

	if m.logger != nil {
		m.logger.WarnContext(ctx, "rpki vrps refresh failed",
			slog.String("source_type", m.sourceType()),
			slog.Bool("retained_previous", m.current.Load() != nil),
			slog.Any("error", err),
		)
	}
}

func (m *RPKIManager) updateAgeGauge(tbl *rpki.Table, now time.Time) {

	if m.metrics == nil || m.metrics.RPKIAgeSeconds == nil || tbl == nil {
		return
	}

	meta := tbl.Metadata()
	if ts := meta.EffectiveTimestamp(); !ts.IsZero() {
		m.metrics.RPKIAgeSeconds.Set(max(now.Sub(ts).Seconds(), 0))
	}
}

func (m *RPKIManager) sourceType() string {

	if strings.TrimSpace(m.cfg.VRPsURL) != "" {
		return "url"
	}

	if strings.TrimSpace(m.cfg.VRPsPath) != "" {
		return "file"
	}

	return "none"
}
