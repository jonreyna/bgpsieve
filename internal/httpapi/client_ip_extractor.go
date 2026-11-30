package httpapi

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

type clientIPKeyType struct{}

// ClientIPExtractor derives the caller IP address from an incoming HTTP request,
// honoring forwarded proxy headers only when RemoteAddr falls within a trusted
// reverse-proxy CIDR.
type ClientIPExtractor struct {
	header string
	cidrs  []netip.Prefix
}

// NewClientIPExtractor constructs a [*ClientIPExtractor] from a header name
// (such as "CF-Connecting-IP" or "X-Forwarded-For") and trusted CIDR strings.
func NewClientIPExtractor(header string, rawCIDRs []string) *ClientIPExtractor {

	cidrs := make([]netip.Prefix, 0, len(rawCIDRs))
	for _, raw := range rawCIDRs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			cidrs = append(cidrs, p)
		}
	}

	return &ClientIPExtractor{
		header: strings.TrimSpace(header),
		cidrs:  cidrs,
	}
}

// Extract returns the canonical client IP string for r.
func (e *ClientIPExtractor) Extract(r *http.Request) string {

	peer := parseRemoteIP(r.RemoteAddr)
	if e == nil || len(e.cidrs) == 0 || !peer.IsValid() || !e.isTrusted(peer) {
		if peer.IsValid() {
			return peer.String()
		}

		return r.RemoteAddr
	}

	if e.header != "" && !strings.EqualFold(e.header, "X-Forwarded-For") {
		if addr, ok := extractDedicatedHeader(r, e.header); ok {
			return addr.String()
		}

		return peer.String()
	}

	if vals := r.Header.Values("X-Forwarded-For"); len(vals) > 0 {
		if ip := e.rightmostUntrusted(strings.Join(vals, ",")); ip.IsValid() {
			return ip.String()
		}
	}

	return peer.String()
}

func extractDedicatedHeader(r *http.Request, header string) (netip.Addr, bool) {

	vals := r.Header.Values(header)
	if len(vals) != 1 {
		return netip.Addr{}, false
	}

	raw := strings.TrimSpace(vals[0])
	if raw == "" {
		return netip.Addr{}, false
	}

	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}

	return addr.Unmap(), true
}

// ContextBefore returns a Go kit RequestFunc storing the extracted client IP
// and Cache-Control: no-cache bypass flag onto ctx.
func (e *ClientIPExtractor) ContextBefore(ctx context.Context, r *http.Request) context.Context {

	ctx = WithClientIP(ctx, e.Extract(r))
	if hasNoCacheDirective(r.Header.Get("Cache-Control")) {
		ctx = WithCacheBypass(ctx, true)
	}

	return ctx
}

// WithClientIP stores ip on ctx.
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPKeyType{}, ip)
}

// ClientIPFromContext returns the client IP stored on ctx, or "".
func ClientIPFromContext(ctx context.Context) string {

	v, ok := ctx.Value(clientIPKeyType{}).(string)
	if !ok {
		return ""
	}

	return v
}

func (e *ClientIPExtractor) isTrusted(addr netip.Addr) bool {

	addr = addr.Unmap()
	for _, cidr := range e.cidrs {
		if cidr.Contains(addr) {
			return true
		}
	}

	return false
}

func (e *ClientIPExtractor) rightmostUntrusted(xff string) netip.Addr {

	parts := strings.Split(xff, ",")
	for _, part := range slices.Backward(parts) {
		raw := strings.TrimSpace(part)
		addr := parseRemoteIP(raw)
		if !addr.IsValid() {
			// Stop walking left on any malformed hop so attackers cannot
			// smuggle spoofed entries behind an unparseable token.
			return netip.Addr{}
		}

		if !e.isTrusted(addr) {
			return addr
		}
	}

	return netip.Addr{}
}

func parseRemoteIP(remoteAddr string) netip.Addr {

	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}

	return addr.Unmap()
}

func hasNoCacheDirective(cacheControl string) bool {

	for part := range strings.SplitSeq(strings.ToLower(cacheControl), ",") {
		if strings.TrimSpace(part) == "no-cache" {
			return true
		}
	}

	return false
}
