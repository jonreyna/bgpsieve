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

	for _, test := range valid {
		t.Run(test.in, func(t *testing.T) {

			t.Parallel()
			got, err := Parse(test.in)
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", test.in, err)
			}

			if got != test.want {
				t.Fatalf("Parse(%q) = %d, want %d", test.in, got, test.want)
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

	for _, input := range invalid {
		t.Run("invalid_"+input, func(t *testing.T) {

			t.Parallel()
			got, err := Parse(input)
			if err == nil {
				t.Fatalf("Parse(%q) = %d, want error", input, got)
			}

			if !errors.Is(err, ErrInvalidASN) {
				t.Fatalf("Parse(%q) error = %v, want ErrInvalidASN", input, err)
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

	for _, test := range cases {
		if got := test.a.FormatAsplain(); got != test.plain {
			t.Errorf("ASN(%d).FormatAsplain() = %q, want %q", test.a, got, test.plain)
		}

		if got := test.a.String(); got != test.plain {
			t.Errorf("ASN(%d).String() = %q, want %q", test.a, got, test.plain)
		}

		if got := test.a.FormatAsdot(); got != test.dot {
			t.Errorf("ASN(%d).FormatAsdot() = %q, want %q", test.a, got, test.dot)
		}

		if got := test.a.Is32Bit(); got != test.bit32 {
			t.Errorf("ASN(%d).Is32Bit() = %v, want %v", test.a, got, test.bit32)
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

	for _, test := range cases {
		if got := test.a.IsTransition(); got != test.transition {
			t.Errorf("ASN(%d).IsTransition() = %v, want %v", test.a, got, test.transition)
		}

		if got := test.a.IsDocumentation(); got != test.doc {
			t.Errorf("ASN(%d).IsDocumentation() = %v, want %v", test.a, got, test.doc)
		}

		if got := test.a.IsPrivate(); got != test.priv {
			t.Errorf("ASN(%d).IsPrivate() = %v, want %v", test.a, got, test.priv)
		}

		if got := test.a.IsReserved(); got != test.reserved {
			t.Errorf("ASN(%d).IsReserved() = %v, want %v", test.a, got, test.reserved)
		}

		if got := test.a.IsSpecial(); got != test.special {
			t.Errorf("ASN(%d).IsSpecial() = %v, want %v", test.a, got, test.special)
		}
	}
}
