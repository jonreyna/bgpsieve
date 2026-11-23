// Package httpapi implements the Go kit HTTP transport, endpoint middleware
// chain, vendor-agnostic raw-expansion caching with detached singleflight
// coalescing, bounded per-IP rate limiting, and RFC 9457 problem-JSON error
// encoding for cmd/bgpsieved.
//
// Derived from bgpq3 by Alexandre Snarskii (snar@snar.spb.ru, 2007-2026).
package httpapi
