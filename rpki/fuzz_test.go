package rpki_test

import (
	"bytes"
	"testing"

	"github.com/jonreyna/bgpsieve/rpki"
)

func FuzzLoadJSON(f *testing.F) {

	f.Add([]byte(`{"roas":[{"asn":13335,"prefix":"1.1.1.0/24","maxLength":24,"ta":"apnic"}]}`))
	f.Add([]byte(`{"metadata":{"buildtime":"2026-12-05T12:00:00Z"},"roas":[{"asn":"AS0","prefix":"192.0.2.0/24"}]}`))
	f.Add([]byte(`{"roas":[]}`))
	f.Add([]byte(`{`))

	f.Fuzz(func(_ *testing.T, data []byte) {

		_, _ = rpki.LoadJSON(bytes.NewReader(data), &rpki.LoadOptions{
			MaxBytes: 1 << 20,
			MaxVRPs:  10000,
			MaxAge:   -1,
		})
	})
}

func FuzzLoadSLURM(f *testing.F) {

	f.Add([]byte(`{"slurmVersion":1,"validationOutputFilters":{"prefixFilters":[{"asn":100}]},"locallyAddedAssertions":{"prefixAssertions":[{"asn":200,"prefix":"192.0.2.0/24","maxPrefixLength":25}]}}`))
	f.Add([]byte(`{"slurmVersion":1}`))
	f.Add([]byte(`{"slurmVersion":2}`))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = rpki.LoadSLURM(bytes.NewReader(data), 1<<20)
	})
}

func FuzzParsePseudoObjects(f *testing.F) {

	f.Add("route: 192.0.2.0/24\norigin: AS100\nmax-length: 25\nsource: RPKI\n")
	f.Add("route6: 2001:db8::/32\norigin: AS64500\nmax-length: 48\n")
	f.Add("route: bad\norigin: AS0\n")

	f.Fuzz(func(_ *testing.T, data string) {
		vrps, _ := rpki.ParsePseudoObjects(data)
		_ = rpki.NewTable(vrps, nil)
	})
}
