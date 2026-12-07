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

		first, err := Parse(input)
		if err != nil {
			return
		}

		plain := first.FormatAsplain()
		gotPlain, err := Parse(plain)
		if err != nil || gotPlain != first {
			t.Fatalf("round-trip asplain failed: input=%q asn=%d plain=%q got=%d err=%v", input, first, plain, gotPlain, err)
		}

		dot := first.FormatAsdot()
		gotDot, err := Parse(dot)
		if err != nil || gotDot != first {
			t.Fatalf("round-trip asdot failed: input=%q asn=%d dot=%q got=%d err=%v", input, first, dot, gotDot, err)
		}
	})
}
