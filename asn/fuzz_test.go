// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package asn

import "testing"

func FuzzParseASN(f *testing.F) {

	seeds := []string{
		"0",
		"1",
		"AS20597",
		"as23456",
		"65535",
		"65536",
		"AS3.3",
		"AS4.0",
		"65535.65535",
		"4294967295",
		"4294967296",
		"AS101.",
		"AS",
		"",
		"-1",
		"1.2.3",
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, input string) {
		a, err := Parse(input)
		if err != nil {
			return
		}

		plain := a.FormatAsplain()
		gotPlain, err := Parse(plain)
		if err != nil || gotPlain != a {
			t.Fatalf("round-trip asplain failed: input=%q asn=%d plain=%q got=%d err=%v", input, a, plain, gotPlain, err)
		}

		dot := a.FormatAsdot()
		gotDot, err := Parse(dot)
		if err != nil || gotDot != a {
			t.Fatalf("round-trip asdot failed: input=%q asn=%d dot=%q got=%d err=%v", input, a, dot, gotDot, err)
		}
	})
}
