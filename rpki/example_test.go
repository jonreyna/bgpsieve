package rpki_test

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/jonreyna/bgpsieve/rpki"
)

func ExampleLoadJSON() {

	const payload = `{"roas":[{"asn":"AS64500","prefix":"192.0.2.0/24","maxLength":25}]}`

	table, err := rpki.LoadJSON(strings.NewReader(payload), &rpki.LoadOptions{
		Source: "example.json",
		MaxAge: -1, // disable freshness check for this static inline fixture
	})
	if err != nil {
		panic(err)
	}

	prefix := netip.MustParsePrefix("192.0.2.0/25")
	fmt.Println(table.Validate(prefix, 64500))
	fmt.Println(table.Validate(prefix, 64501))
	fmt.Println(table.Validate(netip.MustParsePrefix("198.51.100.0/24"), 64500))
	// Output:
	// Valid
	// Invalid
	// NotFound
}

func ExampleApplySLURM() {

	const payload = `{"roas":[{"asn":"AS64500","prefix":"192.0.2.0/24","maxLength":24}]}`

	table, err := rpki.LoadJSON(strings.NewReader(payload), &rpki.LoadOptions{MaxAge: -1})
	if err != nil {
		panic(err)
	}

	const slurmJSON = `{
		"slurmVersion": 1,
		"validationOutputFilters": {"prefixFilters": [], "bgpsecFilters": []},
		"locallyAddedAssertions": {
			"prefixAssertions": [
				{"asn": 64501, "prefix": "198.51.100.0/24", "maxPrefixLength": 24}
			],
			"bgpsecAssertions": []
		}
	}`

	slurm, err := rpki.LoadSLURM(strings.NewReader(slurmJSON), 0)
	if err != nil {
		panic(err)
	}

	merged := rpki.ApplySLURM(table, slurm)
	fmt.Println(merged.Validate(netip.MustParsePrefix("198.51.100.0/24"), 64501))
	// Output:
	// Valid
}
