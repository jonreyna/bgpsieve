package irrd

import "time"

const (
	// DefaultMaxIdlePerKey is the default maximum idle connections retained per
	// (addr, sources) pool bucket.
	DefaultMaxIdlePerKey = 4
	// DefaultMaxTotalConns is the default global cap on active plus idle
	// connections across all pool buckets.
	DefaultMaxTotalConns = 32
	// DefaultMaxConnLifetime is the default maximum age of a pooled IRRd connection.
	DefaultMaxConnLifetime = 10 * time.Minute
	// DefaultMaxIdleTime is the default maximum idle duration before eviction.
	DefaultMaxIdleTime = 45 * time.Second
)

// PoolConfig configures an IRRd connection [*Pool].
type PoolConfig struct {
	// MaxIdlePerKey bounds the number of idle connections retained for each
	// distinct (addr, canonicalSources) bucket (default 4).
	MaxIdlePerKey int
	// MaxTotalConns bounds the total number of active and idle connections
	// across all buckets, evicting least-recently-used idle buckets when full
	// (default 32).
	MaxTotalConns int
	// DialTimeout sets the TCP dial and handshake timeout (default 10s).
	DialTimeout time.Duration
	// IOTimeout sets the fallback per-batch I/O timeout when ctx has no deadline
	// (default 30s).
	IOTimeout time.Duration
	// MaxConnLifetime caps the total lifetime of any pooled connection (default 10m).
	MaxConnLifetime time.Duration
	// MaxIdleTime evicts connections idle longer than this duration (default 45s).
	MaxIdleTime time.Duration
	// PipelineWindow sets the default maximum number of in-flight pipelined
	// commands per connection (default 256).
	PipelineWindow int
	// MaxPayloadBytes caps the maximum byte size of a single IRRd 'A<len>'
	// payload (default 32 MiB).
	MaxPayloadBytes int
	// Identify is the client identification string sent via !n on each new
	// connection (defaults to [DefaultIdentify]; set DisableIdentify to omit).
	Identify string
	// DisableIdentify disables sending the !n handshake command.
	DisableIdentify bool
	// LocalAddr optionally binds outbound sockets to a local IP address (-I).
	LocalAddr string
	// OnConnectionsChange is an optional hook invoked whenever a backend's
	// active or idle connection counts change (for Prometheus gauges).
	OnConnectionsChange func(backend string, active, idle int)
	// OnEvict is an optional hook invoked when an idle or broken connection is
	// evicted with reason "lru", "ttl", "error", or "max_idle".
	OnEvict func(backend, reason string)
}

func (config *PoolConfig) withDefaults() PoolConfig {

	var out PoolConfig
	if config != nil {
		out = *config
	}

	if out.MaxIdlePerKey <= 0 {
		out.MaxIdlePerKey = DefaultMaxIdlePerKey
	}

	if out.MaxTotalConns <= 0 {
		out.MaxTotalConns = DefaultMaxTotalConns
	}

	if out.MaxIdlePerKey > out.MaxTotalConns {
		out.MaxIdlePerKey = out.MaxTotalConns
	}

	if out.DialTimeout <= 0 {
		out.DialTimeout = DefaultDialTimeout
	}

	if out.IOTimeout <= 0 {
		out.IOTimeout = DefaultIOTimeout
	}

	if out.MaxConnLifetime <= 0 {
		out.MaxConnLifetime = DefaultMaxConnLifetime
	}

	if out.MaxIdleTime <= 0 {
		out.MaxIdleTime = DefaultMaxIdleTime
	}

	if out.PipelineWindow <= 0 {
		out.PipelineWindow = DefaultPipelineWindow
	}

	if out.MaxPayloadBytes <= 0 {
		out.MaxPayloadBytes = DefaultMaxPayloadBytes
	}

	if !out.DisableIdentify && out.Identify == "" {
		out.Identify = DefaultIdentify
	}

	return out
}
