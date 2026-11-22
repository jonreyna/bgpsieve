// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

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
var ErrInvalidASN = errors.New("invalid ASN")

const (
	maxASN16 = 65535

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
func Parse(s string) (ASN, error) {

	raw := s
	if len(s) >= 2 && (s[0] == 'A' || s[0] == 'a') && (s[1] == 'S' || s[1] == 's') {
		s = s[2:]
	}

	if s == "" {
		return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
	}

	if hiStr, loStr, hasDot := strings.Cut(s, "."); hasDot {
		hi, err := parseUint16Digits(hiStr)
		if err != nil {
			return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
		}

		lo, err := parseUint16Digits(loStr)
		if err != nil {
			return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
		}

		return ASN((uint32(hi) << 16) | uint32(lo)), nil
	}

	if !isAllASCIIDigits(s) {
		return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
	}

	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %q", ErrInvalidASN, raw)
	}

	return ASN(v), nil
}

// FormatAsplain returns the RFC 5396 asplain decimal representation (for
// example, "20597" or "196611").
func (a ASN) FormatAsplain() string {
	return strconv.FormatUint(uint64(a), 10)
}

// FormatAsdot returns the RFC 5396 asdot representation: 16-bit ASNs
// (<= 65535) are formatted as plain decimal ("20597"), and 32-bit ASNs
// (> 65535) are formatted as "<high>.<low>" ("3.3", "4.0").
func (a ASN) FormatAsdot() string {

	if a <= maxASN16 {
		return a.FormatAsplain()
	}

	hi := uint64(a >> 16)
	lo := uint64(a & maxASN16)
	return strconv.FormatUint(hi, 10) + "." + strconv.FormatUint(lo, 10)
}

// String implements [fmt.Stringer] using asplain notation.
func (a ASN) String() string {
	return a.FormatAsplain()
}

// Is32Bit reports whether a requires 32-bit ASN encoding (a > 65535).
func (a ASN) Is32Bit() bool {
	return a > maxASN16
}

// IsTransition reports whether a is AS23456 (AS_TRANS, RFC 6793).
func (a ASN) IsTransition() bool {
	return a == TransitionASN
}

// IsDocumentation reports whether a falls in the RFC 5398 documentation
// ranges (64496-64511 or 65536-65551).
func (a ASN) IsDocumentation() bool {
	return (a >= doc16Start && a <= doc16End) || (a >= doc32Start && a <= doc32End)
}

// IsPrivate reports whether a falls in the RFC 6996 private-use ranges
// (64512-65534 or 4200000000-4294967294).
func (a ASN) IsPrivate() bool {
	return (a >= priv16Start && a <= priv16End) || (a >= priv32Start && a <= priv32End)
}

// IsReserved reports whether a is reserved by RFC 7607 (0) or RFC 7300
// (65535, 4294967295).
func (a ASN) IsReserved() bool {
	return a == 0 || a == reserved16 || a == reserved32
}

// IsSpecial reports whether a is reserved for documentation, private use, or
// IANA reservation (excluding [TransitionASN], which is controlled separately).
func (a ASN) IsSpecial() bool {
	return a.IsDocumentation() || a.IsPrivate() || a.IsReserved()
}

func parseUint16Digits(s string) (uint16, error) {

	if !isAllASCIIDigits(s) {
		return 0, ErrInvalidASN
	}

	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, err
	}

	return uint16(v), nil
}

func isAllASCIIDigits(s string) bool {

	if s == "" {
		return false
	}

	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}
