// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package radix_test

import (
	"fmt"
	"net/netip"

	"github.com/jonreyna/bgpsieve/radix"
)

func ExampleTree_Aggregate() {

	tree := radix.NewIPv4Tree()
	for _, s := range []string{"10.0.0.0/22", "10.0.0.0/24", "10.0.1.0/24"} {
		tree.Insert(netip.MustParsePrefix(s))
	}

	// Clone before mutating so a cached raw tree stays immutable.
	agg := tree.Clone()
	agg.Aggregate()

	for e := range agg.Entries() {
		if e.IsAggregate {
			fmt.Printf("%s ge %d le %d\n", e.Prefix, e.AggregateLow, e.AggregateHi)
		} else {
			fmt.Printf("%s exact\n", e.Prefix)
		}
	}
	// Output:
	// 10.0.0.0/22 exact
	// 10.0.0.0/23 ge 24 le 24
}

func ExampleExpandRange() {

	prefixes, err := radix.ExpandRange("198.51.100.0/24^25-26", radix.ParseOptions{}, 0, 1024)
	if err != nil {
		panic(err)
	}

	for _, p := range prefixes {
		fmt.Println(p)
	}
	// Output:
	// 198.51.100.0/25
	// 198.51.100.0/26
	// 198.51.100.64/26
	// 198.51.100.128/25
	// 198.51.100.128/26
	// 198.51.100.192/26
}
