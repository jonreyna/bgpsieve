package asn

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// TransitionASN is AS23456 (AS_TRANS), reserved by RFC 6793 for 16-bit-only
// BGP speakers interoperating with 32-bit Autonomous System Numbers.
const TransitionASN ASN = 23456

// ErrInvalidASN indicates that a string could not be parsed as a valid 32-bit
// Autonomous System Number in either asplain or asdot notation.
var ErrInvalidASN = errors.New("invalid asn")

const (
	maxASN16  = 65535
	asn16Bits = 16

	doc16Start ASN = 64496
	doc16End   ASN = 64511

	priv16Start ASN = 64512
	priv16End   ASN = 65534

	reserved16 ASN = 65535

	doc32Start ASN = 65536
	doc32End   ASN = 65551

	priv32Start ASN = 4200000000
	priv32End   ASN = 4294967294

	reserved32 ASN = 4294967295
)

// ASN represents a 32-bit Autonomous System Number (RFC 6793).
type ASN uint32

// Parse parses an Autonomous System Number from asplain ("20597", "196611")
// or asdot ("3.3", "4.0") notation, with an optional case-insensitive "AS"
// prefix ("AS20597", "as3.3").
//
// Parse accepts the full 32-bit range [0, 4294967295]. Callers that forbid
// AS0 (for example, BGP route origins or output AS-path filters) should check
// a == 0 explicitly.
func Parse(input string) (ASN, error) {

	raw := input
	if len(input) >= 2 && (input[0] == 'A' || input[0] == 'a') && (input[1] == 'S' || input[1] == 's') {
		input = input[2:]
	}

	if input == "" {
		return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
	}

	if hiStr, loStr, hasDot := strings.Cut(input, "."); hasDot {
		high, err := parseUint16Digits(hiStr)
		if err != nil {
			return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
		}

		lo, err := parseUint16Digits(loStr)
		if err != nil {
			return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
		}

		return ASN((uint32(high) << asn16Bits) | uint32(lo)), nil
	}

	if !isAllASCIIDigits(input) {
		return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
	}

	v, err := strconv.ParseUint(input, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
	}

	return ASN(v), nil
}

// FormatAsplain returns the RFC 5396 asplain decimal representation (for
// example, "20597" or "196611").
func (value ASN) FormatAsplain() string {
	return strconv.FormatUint(uint64(value), 10)
}

// FormatAsdot returns the RFC 5396 asdot representation: 16-bit ASNs
// (<= 65535) are formatted as plain decimal ("20597"), and 32-bit ASNs
// (> 65535) are formatted as "<high>.<low>" ("3.3", "4.0").
func (value ASN) FormatAsdot() string {

	if value <= maxASN16 {
		return value.FormatAsplain()
	}

	hi := uint64(value >> asn16Bits)
	lo := uint64(value & maxASN16)
	return strconv.FormatUint(hi, 10) + "." + strconv.FormatUint(lo, 10)
}

// String implements [fmt.Stringer] using asplain notation.
func (value ASN) String() string {
	return value.FormatAsplain()
}

// Is32Bit reports whether a requires 32-bit ASN encoding (a > 65535).
func (value ASN) Is32Bit() bool {
	return value > maxASN16
}

// IsTransition reports whether a is AS23456 (AS_TRANS, RFC 6793).
func (value ASN) IsTransition() bool {
	return value == TransitionASN
}

// IsDocumentation reports whether a falls in the RFC 5398 documentation
// ranges (64496-64511 or 65536-65551).
func (value ASN) IsDocumentation() bool {
	return (value >= doc16Start && value <= doc16End) || (value >= doc32Start && value <= doc32End)
}

// IsPrivate reports whether a falls in the RFC 6996 private-use ranges
// (64512-65534 or 4200000000-4294967294).
func (value ASN) IsPrivate() bool {
	return (value >= priv16Start && value <= priv16End) || (value >= priv32Start && value <= priv32End)
}

// IsReserved reports whether a is reserved by RFC 7607 (0) or RFC 7300
// (65535, 4294967295).
func (value ASN) IsReserved() bool {
	return value == 0 || value == reserved16 || value == reserved32
}

// IsSpecial reports whether a is reserved for documentation, private use, or
// IANA reservation (excluding [TransitionASN], which is controlled separately).
func (value ASN) IsSpecial() bool {
	return value.IsDocumentation() || value.IsPrivate() || value.IsReserved()
}

func parseUint16Digits(raw string) (uint16, error) {

	if !isAllASCIIDigits(raw) {
		return 0, ErrInvalidASN
	}

	v, err := strconv.ParseUint(raw, 10, asn16Bits)
	if err != nil {
		return 0, fmt.Errorf("parse uint16: %w", err)
	}

	return uint16(v), nil
}

func isAllASCIIDigits(raw string) bool {

	if raw == "" {
		return false
	}

	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}

	return true
}
