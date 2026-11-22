// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package asn

import (
	"errors"
	"math"
	"testing"
)

func TestParse(t *testing.T) {

	t.Parallel()

	valid := []struct {
		in   string
		want ASN
	}{
		{"0", 0},
		{"AS0", 0},
		{"as0", 0},
		{"0.0", 0},
		{"1", 1},
		{"AS1", 1},
		{"as20597", 20597},
		{"As23456", TransitionASN},
		{"65535", 65535},
		{"65536", 65536},
		{"1.0", 65536},
		{"AS1.0", 65536},
		{"3.3", 196611},
		{"AS3.3", 196611},
		{"4.0", 262144},
		{"AS4.0", 262144},
		{"0.20597", 20597},
		{"65535.65535", math.MaxUint32},
		{"4294967295", math.MaxUint32},
		{"AS4294967295", math.MaxUint32},
		{"4294836226", 4294836226}, // exceeds C bgpq3's 65535*65535 bug ceiling
	}

	for _, tc := range valid {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			got, err := Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tc.in, err)
			}

			if got != tc.want {
				t.Fatalf("Parse(%q) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}

	invalid := []string{
		"",
		"AS",
		"as",
		"AS.",
		".",
		".1",
		"1.",
		"AS101.",
		"1.2.3",
		"-1",
		"+1",
		"AS-1",
		"AS+1",
		"1.-2",
		"1.+2",
		" 123",
		"123 ",
		"123foo",
		"AS123foo",
		"65536.1",
		"1.65536",
		"4294967296",
		"999999999999999999999",
		"AS-ELTEL",
		"0x10",
		"AS１２３", // fullwidth UTF-8 digits
		"١٢٣",   // Arabic-Indic UTF-8 digits
	}

	for _, in := range invalid {
		t.Run("invalid_"+in, func(t *testing.T) {
			t.Parallel()
			got, err := Parse(in)
			if err == nil {
				t.Fatalf("Parse(%q) = %d, want error", in, got)
			}

			if !errors.Is(err, ErrInvalidASN) {
				t.Fatalf("Parse(%q) error = %v, want ErrInvalidASN", in, err)
			}
		})
	}
}

func TestFormatting(t *testing.T) {

	t.Parallel()

	cases := []struct {
		a     ASN
		plain string
		dot   string
		bit32 bool
	}{
		{0, "0", "0", false},
		{20597, "20597", "20597", false},
		{65535, "65535", "65535", false},
		{65536, "65536", "1.0", true},
		{196611, "196611", "3.3", true},
		{262144, "262144", "4.0", true},
		{math.MaxUint32, "4294967295", "65535.65535", true},
	}

	for _, tc := range cases {
		if got := tc.a.FormatAsplain(); got != tc.plain {
			t.Errorf("ASN(%d).FormatAsplain() = %q, want %q", tc.a, got, tc.plain)
		}

		if got := tc.a.String(); got != tc.plain {
			t.Errorf("ASN(%d).String() = %q, want %q", tc.a, got, tc.plain)
		}

		if got := tc.a.FormatAsdot(); got != tc.dot {
			t.Errorf("ASN(%d).FormatAsdot() = %q, want %q", tc.a, got, tc.dot)
		}

		if got := tc.a.Is32Bit(); got != tc.bit32 {
			t.Errorf("ASN(%d).Is32Bit() = %v, want %v", tc.a, got, tc.bit32)
		}
	}
}

func TestClassification(t *testing.T) {

	t.Parallel()

	cases := []struct {
		a          ASN
		transition bool
		doc        bool
		priv       bool
		reserved   bool
		special    bool
	}{
		{0, false, false, false, true, true},
		{1, false, false, false, false, false},
		{20597, false, false, false, false, false},
		{23456, true, false, false, false, false},
		{64495, false, false, false, false, false},
		{64496, false, true, false, false, true},
		{64511, false, true, false, false, true},
		{64512, false, false, true, false, true},
		{65534, false, false, true, false, true},
		{65535, false, false, false, true, true},
		{65536, false, true, false, false, true},
		{65551, false, true, false, false, true},
		{65552, false, false, false, false, false},
		{4199999999, false, false, false, false, false},
		{4200000000, false, false, true, false, true},
		{4294967294, false, false, true, false, true},
		{4294967295, false, false, false, true, true},
	}

	for _, tc := range cases {
		if got := tc.a.IsTransition(); got != tc.transition {
			t.Errorf("ASN(%d).IsTransition() = %v, want %v", tc.a, got, tc.transition)
		}

		if got := tc.a.IsDocumentation(); got != tc.doc {
			t.Errorf("ASN(%d).IsDocumentation() = %v, want %v", tc.a, got, tc.doc)
		}

		if got := tc.a.IsPrivate(); got != tc.priv {
			t.Errorf("ASN(%d).IsPrivate() = %v, want %v", tc.a, got, tc.priv)
		}

		if got := tc.a.IsReserved(); got != tc.reserved {
			t.Errorf("ASN(%d).IsReserved() = %v, want %v", tc.a, got, tc.reserved)
		}

		if got := tc.a.IsSpecial(); got != tc.special {
			t.Errorf("ASN(%d).IsSpecial() = %v, want %v", tc.a, got, tc.special)
		}
	}
}
