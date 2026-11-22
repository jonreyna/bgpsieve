// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package radix

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ParsePrefix parses an IPv4 or IPv6 CIDR prefix or bare IP address into a
// canonical masked [netip.Prefix].
//
// In addition to standard CIDR syntax, ParsePrefix handles real-world IRR/RADB
// quirks preserved from bgpq3:
//   - Bare IP addresses without a "/len" suffix default to /32 (IPv4) or /128 (IPv6).
//   - Trailing ASCII whitespace after the mask length is trimmed (e.g., RADB route6 entries).
//   - Leading zeros in IPv4 octets (e.g., "02.51.252.0/22") are parsed as base-10
//     decimal octets, avoiding C sscanf("%i") octal misinterpretation.
//
// Standard valid CIDR strings take a zero-allocation fast path via
// [netip.ParsePrefix].
func ParsePrefix(s string, opts ParseOptions) (netip.Prefix, error) {

	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}

	trimmed := strings.TrimRight(s, " \t\r\n")
	if trimmed == "" {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidPrefix, s)
	}

	addrStr, maskStr, hasSlash := strings.Cut(trimmed, "/")
	if hasSlash && (maskStr == "" || strings.ContainsRune(maskStr, '/')) {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidPrefix, s)
	}

	addr, ok := parseAddrFlexible(addrStr)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidPrefix, s)
	}

	maxBits := addr.BitLen()
	maskBits := maxBits
	if hasSlash {
		parsedBits, err := parseMaskLen(maskStr, maxBits, opts.CompatClampMasklen)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: %q: %w", ErrInvalidPrefix, s, err)
		}

		maskBits = parsedBits
	}

	return netip.PrefixFrom(addr, maskBits).Masked(), nil
}

// PrefixMask returns the network mask corresponding to p's prefix length
// (for example, 255.255.255.0 for a /24 or ffff:ffff:: for a /32).
// It returns the zero [netip.Addr] if p is invalid.
func PrefixMask(p netip.Prefix) netip.Addr {

	if !p.IsValid() {
		return netip.Addr{}
	}

	if p.Addr().Is4() {
		var b [4]byte
		fillMaskBytes(b[:], p.Bits())
		return netip.AddrFrom4(b)
	}

	var b [16]byte
	fillMaskBytes(b[:], p.Bits())
	return netip.AddrFrom16(b)
}

// PrefixInverseMask returns the wildcard (inverse) mask corresponding to p's
// prefix length (for example, 0.0.0.255 for a /24).
// It returns the zero [netip.Addr] if p is invalid.
func PrefixInverseMask(p netip.Prefix) netip.Addr {

	if !p.IsValid() {
		return netip.Addr{}
	}

	if p.Addr().Is4() {
		var b [4]byte
		fillMaskBytes(b[:], p.Bits())
		for i := range b {
			b[i] = ^b[i]
		}

		return netip.AddrFrom4(b)
	}

	var b [16]byte
	fillMaskBytes(b[:], p.Bits())
	for i := range b {
		b[i] = ^b[i]
	}

	return netip.AddrFrom16(b)
}

func fillMaskBytes(dst []byte, bits int) {

	full := bits / 8
	for i := range full {
		dst[i] = 0xFF
	}

	if rem := bits % 8; rem != 0 {
		dst[full] = byte(0xFF << (8 - rem))
	}
}

func parseAddrFlexible(s string) (netip.Addr, bool) {

	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Zone() != "" {
			return netip.Addr{}, false
		}

		return addr, true
	}

	if strings.ContainsRune(s, ':') {
		return netip.Addr{}, false
	}

	return parseIPv4DecimalOctets(s)
}

func parseIPv4DecimalOctets(s string) (netip.Addr, bool) {

	var octets [4]byte
	rest := s
	for i := range 4 {
		var part string
		if i < 3 {
			var found bool
			part, rest, found = strings.Cut(rest, ".")
			if !found {
				return netip.Addr{}, false
			}
		} else {
			part = rest
			if strings.ContainsRune(part, '.') {
				return netip.Addr{}, false
			}
		}

		if part == "" {
			return netip.Addr{}, false
		}

		val := 0
		for j := range len(part) {
			ch := part[j]
			if ch < '0' || ch > '9' {
				return netip.Addr{}, false
			}

			val = val*10 + int(ch-'0')
			if val > 255 {
				return netip.Addr{}, false
			}
		}

		octets[i] = byte(val)
	}

	return netip.AddrFrom4(octets), true
}

func parseMaskLen(s string, maxBits int, compatClamp bool) (int, error) {

	start := 0
	if s[0] == '-' {
		if !compatClamp || len(s) == 1 {
			return 0, fmt.Errorf("negative mask length %q", s)
		}

		start = 1
	}

	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-numeric mask length %q", s)
		}
	}

	bits, err := strconv.Atoi(s)
	if err != nil {
		if compatClamp {
			return maxBits, nil
		}

		return 0, fmt.Errorf("mask length %q out of range", s)
	}

	if bits < 0 || bits > maxBits {
		if compatClamp {
			return maxBits, nil
		}

		return 0, fmt.Errorf("mask length %d out of range [0,%d]", bits, maxBits)
	}

	return bits, nil
}
