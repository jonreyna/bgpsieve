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

	set := asn.NewSet()
	set.Add(201499)
	set.Add(20597)
	set.Add(112)
	set.Add(20597) // duplicate ignored

	for a := range set.All() {
		fmt.Println(a)
	}

	// Output:
	// 112
	// 20597
	// 201499
}
