package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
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

// RPKIStore loads, refreshes, and atomically swaps the server-managed
// [*rpki.Table] for bgpsieved.
//
// Concurrent HTTP requests read the active table lock-free via [RPKIStore.Table]
// and never observe a partially loaded VRP dataset. Failed refreshes retain the
// last known-good table until its age exceeds the configured max_age.
type RPKIStore struct {
	cfg        config.RPKI
	client     *http.Client
	metrics    *obs.ServiceMetrics
	logger     *slog.Logger
	version    string
	now        func() time.Time
	current    atomic.Pointer[validatorSnapshot]
	refreshMu  sync.Mutex
	mu         sync.RWMutex
	refreshOK  int64
	refreshErr int64
}

// NewRPKIStore constructs an [*RPKIStore] for cfg.
// Call [RPKIStore.Refresh] once at startup and optionally [RPKIStore.Start]
// to run periodic background refreshes.
func NewRPKIStore(cfg *config.RPKI, opts *RPKIStoreOptions) *RPKIStore {

	var char config.RPKI
	if cfg != nil {
		char = *cfg
	}

	var options RPKIStoreOptions
	if opts != nil {
		options = *opts
	}

	client := options.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultRPKIHTTPTimeout}
	}

	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	ver := options.Version
	if ver == "" {
		ver = "dev"
	}

	return &RPKIStore{
		cfg:     char,
		client:  client,
		metrics: options.Metrics,
		logger:  options.Logger,
		version: ver,
		now:     nowFn,
	}
}

// Enabled reports whether a VRP file path or URL is configured.
func (store *RPKIStore) Enabled() bool {
	return store != nil && store.cfg.Enabled()
}

// Refresh loads the configured VRP source (and optional SLURM file) and swaps
// the active table atomically on success. On error, the previously loaded table
// remains active.
func (store *RPKIStore) Refresh(ctx context.Context) (err error) {

	defer func() {
		if recover() != nil {
			err = fmt.Errorf("%w: validator refresh panicked", rpki.ErrInvalidVRP)
			store.recordRefreshError(ctx, err)
		}
	}()

	if !store.Enabled() {
		return nil
	}

	store.refreshMu.Lock()
	defer store.refreshMu.Unlock()
	if cancelErr := ctx.Err(); cancelErr != nil {
		return cancelErr
	}

	tbl, err := store.loadTable(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		err = safeLoadError(err)
		store.recordRefreshError(ctx, err)
		return err
	}

	revision := tbl.Digest()
	if cancelErr := ctx.Err(); cancelErr != nil {
		return cancelErr
	}

	store.current.Store(&validatorSnapshot{table: tbl, digest: revision})
	store.recordRefreshSuccess(ctx, tbl, revision)
	return nil
}

// Start launches the background refresh loop on cfg.RefreshInterval until ctx
// is canceled, returning a channel closed when the loop exits.
func (store *RPKIStore) Start(ctx context.Context) <-chan struct{} {

	done := make(chan struct{})
	if !store.Enabled() || store.cfg.RefreshInterval <= 0 {
		close(done)
		return done
	}

	go func() {

		defer close(done)

		interval := store.cfg.RefreshInterval
		retry := time.Duration(0)
		if store.current.Load() == nil {
			retry = min(firstRefreshRetry, interval)
		}
		timer := time.NewTimer(nextRefresh(interval, retry))
		defer timer.Stop()

		for {
			select {
			case <-ctx.Done():
				return

			case <-timer.C:
				refreshCtx, cancel := context.WithTimeout(ctx, defaultRPKIHTTPTimeout)
				err := store.Refresh(refreshCtx)
				cancel()
				retry = refreshBackoff(interval, retry, err)
				timer.Reset(nextRefresh(interval, retry))
				if err != nil && store.logger != nil {
					store.logger.DebugContext(ctx, "background rpki refresh returned error", slog.Any("error", err))
				}
			}
		}
	}()

	return done
}

const firstRefreshRetry = 5 * time.Second

// Keep the configured cadence on success. Retry failures with bounded
// exponential backoff and jitter to avoid synchronized validator fetches.
func refreshBackoff(interval, previous time.Duration, err error) time.Duration {
	if err == nil {
		return 0
	}
	if previous == 0 {
		return min(firstRefreshRetry, interval)
	}
	return previous + min(previous, interval-previous)
}

func nextRefresh(interval, retry time.Duration) time.Duration {
	if retry == 0 {
		return interval
	}
	//nolint:gosec // Load spreading requires no secret randomness.
	return retry - rand.N(retry/4+1)
}

// Table returns the active [*rpki.Table] and its effective policy digest.
//
// If RPKI is disabled, Table returns (nil, "", nil). If RPKI is enabled but no
// table has loaded yet or the active dataset exceeds max_age, Table returns
// [rpki.ErrStaleData].
func (store *RPKIStore) Table() (*rpki.Table, string, error) {

	if !store.Enabled() {
		return nil, "", nil
	}

	snapshot := store.current.Load()
	if snapshot == nil {
		return nil, "", fmt.Errorf("%w: no VRP dataset loaded", rpki.ErrStaleData)
	}

	tbl := snapshot.table
	now := store.now()
	store.updateAgeGauge(tbl, now)

	if err := tbl.CheckFreshness(now, store.cfg.MaxAge); err != nil {
		return nil, "", err
	}

	return tbl, snapshot.digest, nil
}

// Status returns a privacy-safe snapshot of the RPKI table state for GET /v1/rpki
// and GET /v1/status.
func (store *RPKIStore) Status() RPKIStatus {

	if store == nil {
		return RPKIStatus{SourceType: sourceTypeNone}
	}

	state := RPKIStatus{
		Enabled:       store.cfg.Enabled(),
		SourceType:    store.sourceType(),
		MaxAgeSeconds: int64(store.cfg.MaxAge.Seconds()),
	}

	store.mu.RLock()
	state.RefreshCount = store.refreshOK
	state.RefreshErrors = store.refreshErr
	store.mu.RUnlock()

	if !state.Enabled {
		return state
	}

	snapshot := store.current.Load()
	if snapshot == nil {
		state.Stale = true
		return state
	}

	tbl := snapshot.table
	now := store.now()
	meta := tbl.Metadata()
	state.Loaded = true
	state.VRPCount = tbl.Len()
	state.MalformedCount = meta.Malformed
	state.SLURMFiltered = meta.SLURMFiltered
	state.SLURMAdded = meta.SLURMAdded

	if !meta.GeneratedAt.IsZero() {
		t := meta.GeneratedAt.UTC()
		state.GeneratedAt = &t
	}

	if !meta.LoadedAt.IsZero() {
		t := meta.LoadedAt.UTC()
		state.LoadedAt = &t
	}

	if ts := meta.EffectiveTimestamp(); !ts.IsZero() {
		age := max(now.Sub(ts).Seconds(), 0)
		state.AgeSeconds = &age
		if store.metrics != nil && store.metrics.RPKIAgeSeconds != nil {
			store.metrics.RPKIAgeSeconds.Set(age)
		}
	}

	state.Stale = tbl.CheckFreshness(now, store.cfg.MaxAge) != nil
	return state
}

func (store *RPKIStore) loadTable(ctx context.Context) (*rpki.Table, error) {

	loadOpts := &rpki.LoadOptions{
		MaxAge:   store.cfg.MaxAge,
		MaxBytes: store.cfg.MaxBytes,
		MaxVRPs:  store.cfg.MaxVRPs,
		Now:      store.now,
	}

	var (
		tbl *rpki.Table
		err error
	)

	if strings.TrimSpace(store.cfg.VRPsURL) != "" {
		loadOpts.Source = "url"
		tbl, err = store.fetchURL(ctx, strings.TrimSpace(store.cfg.VRPsURL), loadOpts)
	} else {
		loadOpts.Source = "file"
		tbl, err = rpki.LoadFile(ctx, strings.TrimSpace(store.cfg.VRPsPath), loadOpts)
	}

	if err != nil {
		return nil, err
	}

	if slurmPath := strings.TrimSpace(store.cfg.SLURMPath); slurmPath != "" {
		s, sErr := rpki.LoadSLURMFile(ctx, slurmPath, store.cfg.MaxBytes)
		if sErr != nil {
			return nil, sErr
		}

		tbl = rpki.ApplySLURM(tbl, s)
	}

	if previous := store.current.Load(); previous != nil && tbl.Len()*2 < previous.table.Len() {
		return nil, fmt.Errorf("%w: policy shrank by more than half", rpki.ErrInvalidVRP)
	}

	if tbl.Len() == 0 || tbl.Metadata().Malformed != 0 {
		return nil, fmt.Errorf("%w: empty or incomplete policy", rpki.ErrInvalidVRP)
	}

	if store.cfg.MaxVRPs > 0 && tbl.Len() > store.cfg.MaxVRPs {
		return nil, rpki.ErrTooManyVRPs
	}

	if err := tbl.CheckFreshness(store.now(), store.cfg.MaxAge); err != nil {
		return nil, err
	}

	return tbl, nil
}

func (store *RPKIStore) fetchURL(
	ctx context.Context,
	rawURL string,
	opts *rpki.LoadOptions,
) (*rpki.Table, error) {

	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, errInvalidVRPURL
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build RPKI request: %w", err)
	}

	req.Header.Set("User-Agent", "bgpsieved/"+store.version)

	client := *store.client
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		const maxRedirects = 5
		if len(via) >= maxRedirects || next.URL.Scheme != parsed.Scheme || !strings.EqualFold(next.URL.Host, parsed.Host) {
			return http.ErrUseLastResponse
		}

		if store.client.CheckRedirect != nil {
			return store.client.CheckRedirect(next, via)
		}

		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: validator fetch failed", rpki.ErrInvalidVRP)
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close() //nolint:errcheck,gosec // G104: returning HTTP status error.
		return nil, fmt.Errorf("%w: fetch configured RPKI VRPs returned HTTP %d", errUnexpectedStatus, resp.StatusCode)
	}

	if lastModified, parseErr := http.ParseTime(resp.Header.Get("Last-Modified")); parseErr == nil {
		opts.FallbackTimestamp = lastModified
	}

	tbl, loadErr := rpki.LoadJSON(resp.Body, opts)
	closeErr := resp.Body.Close()
	if loadErr != nil {
		return nil, loadErr
	}

	if closeErr != nil {
		return nil, fmt.Errorf("close RPKI VRP response: %w", closeErr)
	}

	return tbl, nil
}

func (store *RPKIStore) recordRefreshSuccess(ctx context.Context, tbl *rpki.Table, rev string) {

	store.mu.Lock()
	store.refreshOK++
	store.mu.Unlock()

	now := store.now()
	if store.metrics != nil {
		if store.metrics.RPKIVRPs != nil {
			store.metrics.RPKIVRPs.Set(float64(tbl.Len()))
		}

		if store.metrics.RPKIRefreshTotal != nil {
			store.metrics.RPKIRefreshTotal.With("result", "ok").Add(1)
		}
	}

	store.updateAgeGauge(tbl, now)

	if store.logger != nil {
		meta := tbl.Metadata()
		store.logger.InfoContext(ctx, "rpki vrps refreshed",
			slog.String("source_type", store.sourceType()),
			slog.String("revision", rev),
			slog.Int("vrp_count", tbl.Len()),
			slog.Int("malformed_count", meta.Malformed),
			slog.Int("slurm_filtered", meta.SLURMFiltered),
			slog.Int("slurm_added", meta.SLURMAdded),
		)
	}
}

func (store *RPKIStore) recordRefreshError(ctx context.Context, err error) {

	store.mu.Lock()
	store.refreshErr++
	store.mu.Unlock()

	if store.metrics != nil && store.metrics.RPKIRefreshTotal != nil {
		store.metrics.RPKIRefreshTotal.With("result", "error").Add(1)
	}

	if snapshot := store.current.Load(); snapshot != nil {
		store.updateAgeGauge(snapshot.table, store.now())
	}

	if store.logger != nil {
		store.logger.WarnContext(ctx, "rpki vrps refresh failed",
			slog.String("source_type", store.sourceType()),
			slog.Bool("retained_previous", store.current.Load() != nil),
			slog.Any("error", err),
		)
	}
}

func (store *RPKIStore) updateAgeGauge(tbl *rpki.Table, now time.Time) {

	if store.metrics == nil || store.metrics.RPKIAgeSeconds == nil || tbl == nil {
		return
	}

	meta := tbl.Metadata()
	if ts := meta.EffectiveTimestamp(); !ts.IsZero() {
		store.metrics.RPKIAgeSeconds.Set(max(now.Sub(ts).Seconds(), 0))
	}
}

func (store *RPKIStore) sourceType() string {

	if strings.TrimSpace(store.cfg.VRPsURL) != "" {
		return "url"
	}

	if strings.TrimSpace(store.cfg.VRPsPath) != "" {
		return "file"
	}

	return sourceTypeNone
}

func safeLoadError(err error) error {

	for _, kind := range []error{
		rpki.ErrStaleData, rpki.ErrTooManyVRPs, rpki.ErrPayloadTooLarge, errUnexpectedStatus, errInvalidVRPURL,
	} {
		if errors.Is(err, kind) {
			return kind
		}
	}

	return rpki.ErrInvalidVRP
}
