package radix

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// DefaultMaxExpandedPrefixes is the safety ceiling applied by [ExpandRange]
// and [InsertRange] when maxExpanded <= 0.
const DefaultMaxExpandedPrefixes = 1 << 20 // 1,048,576 prefixes

const highBitMask = 0x80

var errInvalidRangeBound = errors.New("invalid range bound")

// ExpandRange parses an RPSL prefix-range expression ("<prefix>^+",
// "<prefix>^-", "<prefix>^n", or "<prefix>^n-m") and returns the expanded
// prefixes in deterministic pre-order.
//
// If maxLen > 0, prefixes longer than maxLen are excluded and the upper bound
// of the range is clamped to maxLen (matching bgpq3's -m semantics).
//
// Before allocating, ExpandRange computes the exact expansion cardinality and
// returns [ErrRangeTooLarge] if it exceeds maxExpanded (or
// [DefaultMaxExpandedPrefixes] when maxExpanded <= 0).
func ExpandRange(s string, opts ParseOptions, maxLen uint8, maxExpanded int) ([]netip.Prefix, error) {

	base, minLen, maxRangeLen, count, err := parseAndCountRange(s, opts, maxLen, maxExpanded)
	if err != nil {
		return nil, err
	}

	if count == 0 {
		return nil, nil
	}

	out := make([]netip.Prefix, 0, count)
	emitSpecifics(base, minLen, maxRangeLen, func(p netip.Prefix) {
		out = append(out, p)
	})

	return out, nil
}

// CountRange validates a bgpq3 range notation string s and returns the total
// number of expanded prefixes it produces without inserting them into a tree.
func CountRange(s string, opts ParseOptions, maxLen uint8, maxExpanded int) (int, error) {

	//nolint:dogsled // CountRange only needs the count from the shared parser
	_, _, _, count, err := parseAndCountRange(s, opts, maxLen, maxExpanded)
	if err != nil {
		return 0, err
	}

	return count, nil
}

// InsertRange parses and expands an RPSL prefix-range expression directly into
// t without allocating an intermediate prefix slice, returning the number of
// newly inserted active prefixes.
//
// If the base prefix's address family does not match t, InsertRange returns
// [ErrFamilyMismatch].
func InsertRange(tree *Tree, raw string, opts ParseOptions, maxLen uint8, maxExpanded int) (int, error) {

	if tree == nil {
		return 0, nil
	}

	base, minLen, maxRangeLen, count, err := parseAndCountRange(raw, opts, maxLen, maxExpanded)
	if err != nil {
		return 0, err
	}

	if base.Addr().Is6() != tree.ipv6 {
		return 0, fmt.Errorf("%w: prefix %s does not match tree", ErrFamilyMismatch, base)
	}

	if count == 0 {
		return 0, nil
	}

	inserted := 0
	emitSpecifics(base, minLen, maxRangeLen, func(p netip.Prefix) {
		if tree.Insert(p) {
			inserted++
		}
	})

	return inserted, nil
}

func parseAndCountRange(
	raw string,
	opts ParseOptions,
	maxLen uint8,
	maxExpanded int,
) (netip.Prefix, uint8, uint8, int, error) {

	prefixPart, rangePart, hasCaret := strings.Cut(raw, "^")
	if !hasCaret || prefixPart == "" || rangePart == "" {
		return netip.Prefix{}, 0, 0, 0, fmt.Errorf("%w: %q", ErrInvalidRange, raw)
	}

	rangePart = strings.TrimRight(rangePart, " \t\r\n")
	if rangePart == "" {
		return netip.Prefix{}, 0, 0, 0, fmt.Errorf("%w: %q", ErrInvalidRange, raw)
	}

	base, err := ParsePrefix(prefixPart, opts)
	if err != nil {
		return netip.Prefix{}, 0, 0, 0, fmt.Errorf("%w: %w", ErrInvalidRange, err)
	}

	afMaxBits := uint8(base.Addr().BitLen()) //nolint:gosec // BitLen is 32 or 128.
	effectiveMax := afMaxBits
	if maxLen > 0 && maxLen < afMaxBits {
		effectiveMax = maxLen
	}

	baseBits := uint8(base.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	minLen, maxRangeLen, err := parseRangeSpec(rangePart, baseBits, effectiveMax, afMaxBits)
	if err != nil {
		return netip.Prefix{}, 0, 0, 0, fmt.Errorf("%w: %q: %w", ErrInvalidRange, raw, err)
	}

	if maxLen > 0 && baseBits > maxLen {
		return base, 0, 0, 0, nil
	}

	if maxRangeLen > effectiveMax {
		maxRangeLen = effectiveMax
	}

	if minLen > maxRangeLen {
		return base, 0, 0, 0, nil
	}

	limit := maxExpanded
	if limit <= 0 {
		limit = DefaultMaxExpandedPrefixes
	}

	count, err := countRangeExpansion(baseBits, minLen, maxRangeLen, limit)
	if err != nil {
		return netip.Prefix{}, 0, 0, 0, err
	}

	return base, minLen, maxRangeLen, count, nil
}

func parseRangeSpec(spec string, baseBits, effectiveMax, afMaxBits uint8) (uint8, uint8, error) {

	switch spec {
	case "+":
		return baseBits, effectiveMax, nil

	case "-":
		if baseBits == afMaxBits {
			return afMaxBits, 0, nil // yields zero specifics cleanly
		}

		return baseBits + 1, effectiveMax, nil
	}

	minStr, maxStr, hasDash := strings.Cut(spec, "-")
	minVal, err := parseRangeLength(minStr)
	if err != nil {
		return 0, 0, err
	}

	maxVal := minVal
	if hasDash {
		maxVal, err = parseRangeLength(maxStr)
		if err != nil {
			return 0, 0, err
		}
	}

	if minVal < baseBits {
		return 0, 0, fmt.Errorf("%w: min %d < prefix length %d", errInvalidRangeBound, minVal, baseBits)
	}

	if maxVal > afMaxBits {
		return 0, 0, fmt.Errorf("%w: max %d > %d", errInvalidRangeBound, maxVal, afMaxBits)
	}

	if minVal > maxVal {
		return 0, 0, fmt.Errorf("%w: min %d > max %d", errInvalidRangeBound, minVal, maxVal)
	}

	return minVal, maxVal, nil
}

func parseRangeLength(raw string) (uint8, error) {

	if raw == "" {
		return 0, fmt.Errorf("%w: empty", errInvalidRangeBound)
	}

	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("%w: non-numeric %q", errInvalidRangeBound, raw)
		}
	}

	v, err := strconv.ParseUint(raw, 10, 8)
	if err != nil {
		return 0, fmt.Errorf("%w: %q out of bounds", errInvalidRangeBound, raw)
	}

	return uint8(v), nil
}

func countRangeExpansion(baseBits, minLen, maxRangeLen uint8, limit int) (int, error) {

	if limit <= 0 {
		return 0, fmt.Errorf("%w: exceeds limit %d", ErrRangeTooLarge, limit)
	}

	var total uint64
	uLimit := uint64(limit)
	for k := int(minLen); k <= int(maxRangeLen); k++ {
		shift := k - int(baseBits)
		if shift < 0 || shift >= 63 {
			return 0, fmt.Errorf("%w: exceeds limit %d", ErrRangeTooLarge, limit)
		}

		layer := uint64(1) << uint(shift)
		if layer > uLimit-total {
			return 0, fmt.Errorf("%w: exceeds limit %d", ErrRangeTooLarge, limit)
		}

		total += layer
	}

	return int(total), nil
}

func emitSpecifics(prefix netip.Prefix, minLen, maxRangeLen uint8, emit func(netip.Prefix)) {

	curBits := uint8(prefix.Bits()) //nolint:gosec // Masked prefix Bits is 0..128.
	if curBits >= minLen {
		emit(prefix)
	}

	if curBits >= maxRangeLen {
		return
	}

	nextBits := curBits + 1
	left := netip.PrefixFrom(prefix.Addr(), int(nextBits))
	emitSpecifics(left, minLen, maxRangeLen, emit)

	right := netip.PrefixFrom(setBit(prefix.Addr(), nextBits), int(nextBits))
	emitSpecifics(right, minLen, maxRangeLen, emit)
}

func setBit(addr netip.Addr, bit1Based uint8) netip.Addr {

	byteIdx := (bit1Based - 1) / bitsPerByte
	mask := byte(highBitMask >> ((bit1Based - 1) % bitsPerByte))
	if addr.Is4() {
		b := addr.As4()
		b[byteIdx] |= mask
		return netip.AddrFrom4(b)
	}

	b := addr.As16()
	b[byteIdx] |= mask
	return netip.AddrFrom16(b)
}
