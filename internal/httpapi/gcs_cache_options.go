package httpapi

import (
	"log/slog"
	"net/http"
	"time"
)

// GCSCacheOptions configures a pure-stdlib [GCSCache] backed by Google Cloud
// Storage JSON API and the GCE/Cloud Run metadata token server.
type GCSCacheOptions struct {
	// Bucket is the target Google Cloud Storage bucket name (required).
	Bucket string
	// Prefix is the object key prefix within Bucket (default "bgpsieve/v1/").
	Prefix string
	// StorageBaseURL overrides the GCS REST API base URL (default "https://storage.googleapis.com").
	StorageBaseURL string
	// MetadataTokenURL overrides the GCE metadata OAuth2 token URL for testing.
	MetadataTokenURL string
	// HTTPClient overrides the HTTP client used for GCS and metadata requests.
	HTTPClient *http.Client
	// MaxSnapshotBytes bounds the maximum decompressed snapshot size (default 16 MiB).
	MaxSnapshotBytes int64
	// Logger receives non-fatal warning logs when GCS operations fail.
	Logger *slog.Logger
	// Now optionally injects a deterministic clock for tests.
	Now func() time.Time
}
