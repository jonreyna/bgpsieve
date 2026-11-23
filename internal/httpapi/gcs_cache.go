package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultGCSPrefix           = "bgpsieve/v1/"
	defaultGCSStorageBaseURL   = "https://storage.googleapis.com"
	defaultGCMetadataEndpoint  = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
	defaultGCSHTTPTimeout      = 5 * time.Second
	gcsTokenRefreshMargin      = 60 * time.Second
	maxMetadataResponseBytes   = 64 << 10
	maxCompressedSnapshotBytes = 16 << 20
)

// GCSCache implements [RawCache] using pure Go stdlib HTTP calls against the
// Google Cloud Storage JSON API and Cloud Run metadata server so Cloud Run
// scale-to-zero instances preserve warm raw expansions without pulling in the
// Google Cloud SDK dependency tree.
type GCSCache struct {
	bucket           string
	prefix           string
	storageBaseURL   string
	metadataTokenURL string
	client           *http.Client
	maxSnapshotBytes int64
	logger           *slog.Logger
	nowFn            func() time.Time

	tokenMu     sync.Mutex
	cachedToken string
	tokenExpiry time.Time
}

// NewGCSCache constructs a [*GCSCache] from opts. Returns nil when opts is nil
// or opts.Bucket is empty.
func NewGCSCache(opts *GCSCacheOptions) *GCSCache {

	if opts == nil || strings.TrimSpace(opts.Bucket) == "" {
		return nil
	}

	prefix := opts.Prefix
	if prefix == "" {
		prefix = defaultGCSPrefix
	}

	storageBase := strings.TrimRight(opts.StorageBaseURL, "/")
	if storageBase == "" {
		storageBase = defaultGCSStorageBaseURL
	}

	metaURL := opts.MetadataTokenURL
	if metaURL == "" {
		metaURL = defaultGCMetadataEndpoint
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultGCSHTTPTimeout}
	}

	maxBytes := opts.MaxSnapshotBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxSnapshotBytes
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &GCSCache{
		bucket:           strings.TrimSpace(opts.Bucket),
		prefix:           prefix,
		storageBaseURL:   storageBase,
		metadataTokenURL: metaURL,
		client:           client,
		maxSnapshotBytes: maxBytes,
		logger:           opts.Logger,
		nowFn:            nowFn,
	}
}

// Get downloads and decodes the gzipped [RawSnapshot] for key from GCS,
// returning false on cache miss, expiration past StaleUntil, or transient errors.
func (c *GCSCache) Get(ctx context.Context, key string) (*CachedExpansion, bool) {

	if c == nil {
		return nil, false
	}

	token, err := c.accessToken(ctx)
	if err != nil {
		c.warn(ctx, "token", err)
		return nil, false
	}

	objName := c.objectName(key)
	endpoint := fmt.Sprintf("%s/storage/v1/b/%s/o/%s?alt=media",
		c.storageBaseURL,
		url.PathEscape(c.bucket),
		url.PathEscape(objName),
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		c.warn(ctx, "build_get", err)
		return nil, false
	}

	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.client.Do(req)
	if err != nil {
		c.warn(ctx, "get", err)
		return nil, false
	}

	defer closeIgnore(resp.Body)

	if resp.StatusCode == http.StatusNotFound {
		return nil, false
	}

	if resp.StatusCode != http.StatusOK {
		c.warn(ctx, "get_status", fmt.Errorf("status %d", resp.StatusCode))
		return nil, false
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCompressedSnapshotBytes+1))
	if err != nil {
		c.warn(ctx, "read_body", err)
		return nil, false
	}

	if len(body) > maxCompressedSnapshotBytes {
		c.warn(ctx, "size_limit", fmt.Errorf("exceeds %d bytes", maxCompressedSnapshotBytes))
		return nil, false
	}

	snap, err := UnmarshalGzipSnapshot(body, c.maxSnapshotBytes)
	if err != nil {
		c.warn(ctx, "decode", err)
		return nil, false
	}

	entry := snap.ToCachedExpansion()
	if entry == nil {
		return nil, false
	}

	if !entry.StaleUntil.IsZero() && c.nowFn().After(entry.StaleUntil) {
		return nil, false
	}

	return entry, true
}

// Set encodes val as a gzipped [RawSnapshot] and uploads it to GCS. Upload
// errors are logged and ignored so cache persistence failures never break queries.
func (c *GCSCache) Set(ctx context.Context, key string, val *CachedExpansion) {

	if c == nil || val == nil {
		return
	}

	blob, err := SnapshotFromCached(val).MarshalGzip()
	if err != nil {
		c.warn(ctx, "marshal", err)
		return
	}

	token, err := c.accessToken(ctx)
	if err != nil {
		c.warn(ctx, "token", err)
		return
	}

	objName := c.objectName(key)
	endpoint := fmt.Sprintf("%s/upload/storage/v1/b/%s/o?uploadType=media&name=%s",
		c.storageBaseURL,
		url.PathEscape(c.bucket),
		url.QueryEscape(objName),
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(blob))
	if err != nil {
		c.warn(ctx, "build_set", err)
		return
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/gzip")

	resp, err := c.client.Do(req)
	if err != nil {
		c.warn(ctx, "set", err)
		return
	}

	defer closeIgnore(resp.Body)

	if _, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); copyErr != nil {
		c.warn(ctx, "drain_set_body", copyErr)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.warn(ctx, "set_status", fmt.Errorf("status %d", resp.StatusCode))
	}
}

func (c *GCSCache) objectName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return c.prefix + hex.EncodeToString(sum[:]) + ".json.gz"
}

func (c *GCSCache) accessToken(ctx context.Context) (string, error) {

	c.tokenMu.Lock()
	if c.cachedToken != "" && c.nowFn().Add(gcsTokenRefreshMargin).Before(c.tokenExpiry) {
		tok := c.cachedToken
		c.tokenMu.Unlock()
		return tok, nil
	}

	c.tokenMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.metadataTokenURL, http.NoBody)
	if err != nil {
		return "", fmt.Errorf("build metadata token request: %w", err)
	}

	req.Header.Set("Metadata-Flavor", "Google")

	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request metadata token: %w", err)
	}

	defer closeIgnore(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("metadata server status %d", resp.StatusCode)
	}

	var payload struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxMetadataResponseBytes)).Decode(&payload); err != nil {
		return "", fmt.Errorf("decode metadata token: %w", err)
	}

	if payload.AccessToken == "" {
		return "", errors.New("empty access_token from metadata server")
	}

	expiry := c.nowFn().Add(time.Duration(max(payload.ExpiresIn, 60)) * time.Second)

	c.tokenMu.Lock()
	c.cachedToken = payload.AccessToken
	c.tokenExpiry = expiry
	c.tokenMu.Unlock()

	return payload.AccessToken, nil
}

func (c *GCSCache) warn(ctx context.Context, op string, err error) {

	if c.logger != nil {
		c.logger.WarnContext(ctx, "gcs cache operation failed",
			slog.String("op", op),
			slog.String("bucket", c.bucket),
			slog.Any("error", err),
		)
	}
}

func closeIgnore(c io.Closer) {
	if err := c.Close(); err != nil {
		return
	}
}
