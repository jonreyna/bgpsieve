package rpki

import "time"

const (
	// DefaultMaxBytes is the default maximum byte size accepted when loading
	// VRP or SLURM JSON documents (128 MiB).
	DefaultMaxBytes int64 = 128 << 20
	// DefaultMaxVRPs is the default safety cap on distinct VRP entries loaded
	// from a single dataset.
	DefaultMaxVRPs = 2_000_000
	// DefaultMaxAge is the default freshness threshold for VRP datasets (24h).
	DefaultMaxAge = 24 * time.Hour
)

// LoadOptions configures bounds and freshness checks when loading VRP JSON
// datasets via [LoadJSON] or [LoadFile].
type LoadOptions struct {
	// MaxBytes caps the input payload size. Zero uses [DefaultMaxBytes].
	MaxBytes int64
	// MaxVRPs caps the number of VRP entries accepted. Zero uses [DefaultMaxVRPs].
	MaxVRPs int
	// MaxAge rejects datasets older than MaxAge with [ErrStaleData]. Zero uses
	// [DefaultMaxAge]; a negative duration disables freshness checking.
	MaxAge time.Duration
	// Now supplies the reference clock for freshness checking (defaults to [time.Now]).
	Now func() time.Time
	// Source labels where the dataset came from (file path, URL, etc.).
	Source string
	// FallbackTimestamp supplies the source's modification time (such as a
	// file's mtime or an HTTP Last-Modified header), used for freshness when
	// the JSON document does not declare an export timestamp.
	FallbackTimestamp time.Time
}

func normalizeLoadOptions(opts *LoadOptions) LoadOptions {

	var o LoadOptions
	if opts != nil {
		o = *opts
	}

	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}

	if o.MaxVRPs <= 0 {
		o.MaxVRPs = DefaultMaxVRPs
	}

	if o.MaxAge == 0 {
		o.MaxAge = DefaultMaxAge
	}

	if o.Now == nil {
		o.Now = time.Now
	}

	return o
}
