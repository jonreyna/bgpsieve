package format_test

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"

	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/radix"
)

func ExampleDefaultRegistry() {

	tree := radix.NewTree(false)
	tree.Insert(netip.MustParsePrefix("10.0.0.0/22"))
	tree.Insert(netip.MustParsePrefix("10.0.0.0/24"))
	tree.Insert(netip.MustParsePrefix("10.0.1.0/24"))
	tree.Aggregate()

	spec, _ := format.DefaultRegistry().Lookup(format.VendorJuniper)

	var out bytes.Buffer
	err := spec.Formatter.Format(context.Background(), &out, &format.Result{V4: tree}, &format.Options{
		Generation: format.GenEACL,
		Name:       "eltel/specifics",
		Match:      "community blackhole",
	})

	if err != nil {
		panic(err)
	}

	fmt.Print(out.String())

	// Output:
	// policy-options {
	//  policy-statement eltel {
	//   term specifics {
	// replace:
	//    from {
	//     community blackhole;
	//     route-filter 10.0.0.0/22 exact;
	//     route-filter 10.0.0.0/23 prefix-length-range /24-/24;
	//    }
	//   }
	//  }
	// }
}
