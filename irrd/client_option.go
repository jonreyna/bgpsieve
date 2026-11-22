package irrd

import "time"

const (
	// DefaultPort is the standard IANA port for IRRd / WHOIS services.
	DefaultPort = "43"
	// DefaultDialTimeout is the default TCP dial timeout when none is configured.
	DefaultDialTimeout = 10 * time.Second
	// DefaultIOTimeout is the default per-batch I/O timeout when ctx has no deadline.
	DefaultIOTimeout = 30 * time.Second
	// DefaultPipelineWindow is the default maximum number of in-flight pipelined commands.
	DefaultPipelineWindow = 256
	// DefaultMaxPayloadBytes is the default safety cap on a single IRRd 'A<len>' payload (32 MiB).
	DefaultMaxPayloadBytes = 32 << 20
	// DefaultIdentify is the default honest client identifier sent via !n.
	DefaultIdentify = "bgpsieve (+https://github.com/jonreyna/bgpsieve)"
)

type clientConfig struct {
	sources         []string
	identify        string
	disableIdentify bool
	localAddr       string
	dialTimeout     time.Duration
	ioTimeout       time.Duration
	pipelineWindow  int
	maxPayloadBytes int
	sequential      bool
}

func defaultClientConfig() clientConfig {

	return clientConfig{
		identify:        DefaultIdentify,
		dialTimeout:     DefaultDialTimeout,
		ioTimeout:       DefaultIOTimeout,
		pipelineWindow:  DefaultPipelineWindow,
		maxPayloadBytes: DefaultMaxPayloadBytes,
	}
}

// ClientOption configures a direct IRRd [*Client] created by [Dial] or [NewClient].
type ClientOption func(*clientConfig)

// WithSources configures the ordered list of IRR database sources sent during
// session handshake via !s<sources>.
func WithSources(sources ...string) ClientOption {
	return func(c *clientConfig) {
		c.sources = append([]string(nil), sources...)
	}
}

// WithIdentify sets the client identification string sent during handshake via
// !n<agent>. Passing an empty string disables sending !n.
func WithIdentify(agent string) ClientOption {

	return func(c *clientConfig) {
		if agent == "" {
			c.disableIdentify = true
			c.identify = ""
			return
		}

		c.disableIdentify = false
		c.identify = agent
	}
}

// WithLocalAddr binds outbound TCP sockets to the specified local IP address
// (matching bgpq3's -I laddr flag).
func WithLocalAddr(ip string) ClientOption {
	return func(c *clientConfig) {
		c.localAddr = ip
	}
}

// WithDialTimeout sets the TCP dial and handshake timeout.
func WithDialTimeout(d time.Duration) ClientOption {
	return func(c *clientConfig) {
		c.dialTimeout = d
	}
}

// WithIOTimeout sets the fallback I/O timeout applied when a caller's context
// carries no deadline.
func WithIOTimeout(d time.Duration) ClientOption {
	return func(c *clientConfig) {
		c.ioTimeout = d
	}
}

// WithPipelineWindow configures the maximum number of in-flight pipelined
// requests allowed simultaneously on a single connection.
func WithPipelineWindow(n int) ClientOption {
	return func(c *clientConfig) {
		c.pipelineWindow = n
	}
}

// WithMaxPayloadBytes sets the maximum allowed byte length of a single IRRd
// 'A<len>' response payload.
func WithMaxPayloadBytes(n int) ClientOption {
	return func(c *clientConfig) {
		c.maxPayloadBytes = n
	}
}

// WithSequential disables IRRd request pipelining by setting the in-flight
// window to 1 (matching bgpq3's -T flag).
func WithSequential(seq bool) ClientOption {
	return func(c *clientConfig) {
		c.sequential = seq
	}
}
