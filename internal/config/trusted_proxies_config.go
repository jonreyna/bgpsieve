package config

// TrustedProxiesConfig controls how client IP addresses are extracted behind
// reverse proxies such as Cloudflare or Google Cloud Run.
type TrustedProxiesConfig struct {
	// Header names the forwarded client IP header (for example, CF-Connecting-IP
	// or X-Forwarded-For).
	Header string `yaml:"header"`
	// CIDRs lists CIDR blocks whose peer RemoteAddr is trusted to supply Header.
	CIDRs []string `yaml:"cidrs"`
}
