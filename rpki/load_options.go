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

	var options LoadOptions
	if opts != nil {
		options = *opts
	}

	if options.MaxBytes <= 0 {
		options.MaxBytes = DefaultMaxBytes
	}

	if options.MaxVRPs <= 0 {
		options.MaxVRPs = DefaultMaxVRPs
	}

	if options.MaxAge == 0 {
		options.MaxAge = DefaultMaxAge
	}

	if options.Now == nil {
		options.Now = time.Now
	}

	return options
}
