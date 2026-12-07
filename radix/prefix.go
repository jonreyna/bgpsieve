package radix

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	bitsPerByte        = 8
	fullByteMask       = 0xFF
	decimalBase        = 10
	maxByteValue       = 255
	lastIPv4OctetIndex = 3
)

var errInvalidMaskLength = errors.New("invalid mask length")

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
func ParsePrefix(raw string, opts ParseOptions) (netip.Prefix, error) {

	if p, err := netip.ParsePrefix(raw); err == nil {
		return p.Masked(), nil
	}

	trimmed := strings.TrimRight(raw, " \t\r\n")
	if trimmed == "" {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidPrefix, raw)
	}

	addrStr, maskStr, hasSlash := strings.Cut(trimmed, "/")
	if hasSlash && (maskStr == "" || strings.ContainsRune(maskStr, '/')) {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidPrefix, raw)
	}

	addr, ok := parseAddrFlexible(addrStr)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidPrefix, raw)
	}

	maxBits := addr.BitLen()
	maskBits := maxBits
	if hasSlash {
		parsedBits, err := parseMaskLen(maskStr, maxBits, opts.CompatClampMasklen)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: %q: %w", ErrInvalidPrefix, raw, err)
		}

		maskBits = parsedBits
	}

	return netip.PrefixFrom(addr, maskBits).Masked(), nil
}

// PrefixMask returns the network mask corresponding to p's prefix length
// (for example, 255.255.255.0 for a /24 or ffff:ffff:: for a /32).
// It returns the zero [netip.Addr] if p is invalid.
func PrefixMask(prefix netip.Prefix) netip.Addr {

	if !prefix.IsValid() {
		return netip.Addr{}
	}

	if prefix.Addr().Is4() {
		var b [4]byte
		fillMaskBytes(b[:], prefix.Bits())
		return netip.AddrFrom4(b)
	}

	var b [16]byte
	fillMaskBytes(b[:], prefix.Bits())
	return netip.AddrFrom16(b)
}

// PrefixInverseMask returns the wildcard (inverse) mask corresponding to p's
// prefix length (for example, 0.0.0.255 for a /24).
// It returns the zero [netip.Addr] if p is invalid.
func PrefixInverseMask(prefix netip.Prefix) netip.Addr {

	if !prefix.IsValid() {
		return netip.Addr{}
	}

	if prefix.Addr().Is4() {
		var data [4]byte
		fillMaskBytes(data[:], prefix.Bits())
		for i := range data {
			data[i] = ^data[i]
		}

		return netip.AddrFrom4(data)
	}

	var raw [16]byte
	fillMaskBytes(raw[:], prefix.Bits())
	for i := range raw {
		raw[i] = ^raw[i]
	}

	return netip.AddrFrom16(raw)
}

func fillMaskBytes(dst []byte, bits int) {

	full := bits / bitsPerByte
	for i := range full {
		dst[i] = fullByteMask
	}

	if rem := bits % bitsPerByte; rem != 0 {
		dst[full] = byte(fullByteMask << (bitsPerByte - rem))
	}
}

func parseAddrFlexible(raw string) (netip.Addr, bool) {

	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return netip.Addr{}, false
		}

		return addr, true
	}

	if strings.ContainsRune(raw, ':') {
		return netip.Addr{}, false
	}

	return parseIPv4DecimalOctets(raw)
}

func parseIPv4DecimalOctets(s string) (netip.Addr, bool) {

	var octets [4]byte
	rest := s
	for i := range 4 {
		var part string
		if i < lastIPv4OctetIndex {
			var found bool
			part, rest, found = strings.Cut(rest, ".")
			if !found {
				return netip.Addr{}, false
			}
		} else {
			if strings.ContainsRune(rest, '.') {
				return netip.Addr{}, false
			}

			part = rest
		}

		octet, ok := parseDecimalOctet(part)
		if !ok {
			return netip.Addr{}, false
		}

		octets[i] = octet
	}

	return netip.AddrFrom4(octets), true
}

func parseDecimalOctet(part string) (byte, bool) {

	if part == "" {
		return 0, false
	}

	val := 0
	for j := range len(part) {
		ch := part[j]
		if ch < '0' || ch > '9' {
			return 0, false
		}

		val = val*decimalBase + int(ch-'0')
		if val > maxByteValue {
			return 0, false
		}
	}

	return byte(val), true
}

func parseMaskLen(raw string, maxBits int, compatClamp bool) (int, error) {

	start := 0
	if raw[0] == '-' {
		if !compatClamp || len(raw) == 1 {
			return 0, fmt.Errorf("%w: negative %q", errInvalidMaskLength, raw)
		}

		start = 1
	}

	for i := start; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("%w: non-numeric %q", errInvalidMaskLength, raw)
		}
	}

	bits, err := strconv.Atoi(raw)
	if err != nil {
		if compatClamp {
			return maxBits, nil
		}

		return 0, fmt.Errorf("%w: %q out of range", errInvalidMaskLength, raw)
	}

	if bits < 0 || bits > maxBits {
		if compatClamp {
			return maxBits, nil
		}

		return 0, fmt.Errorf("%w: %d out of range [0,%d]", errInvalidMaskLength, bits, maxBits)
	}

	return bits, nil
}
