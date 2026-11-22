// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package asn_test

import (
	"fmt"

	"github.com/jonreyna/bgpsieve/asn"
)

func ExampleParse() {

	a, err := asn.Parse("AS3.3")
	if err != nil {
		panic(err)
	}

	fmt.Printf("asplain=%s asdot=%s is32bit=%v\n", a.FormatAsplain(), a.FormatAsdot(), a.Is32Bit())
	// Output:
	// asplain=196611 asdot=3.3 is32bit=true
}

func ExampleSet() {

	s := asn.NewSet()
	s.Add(201499)
	s.Add(20597)
	s.Add(112)
	s.Add(20597) // duplicate ignored

	for a := range s.All() {
		fmt.Println(a)
	}
	// Output:
	// 112
	// 20597
	// 201499
}
