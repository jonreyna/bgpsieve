package bgpsieve_test

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
)

func ExampleGenerator_Generate() {

	// Pool lifecycle (io.Closer) is owned cleanly by the caller, not the request API.
	pool := irrd.NewPool(&irrd.PoolConfig{
		MaxIdlePerKey: 4,
		MaxTotalConns: 64,
		DialTimeout:   5 * time.Second,
	})

	defer func() {
		if err := pool.Close(); err != nil {
			panic(err)
		}
	}()

	reg := format.DefaultRegistry()
	gen := bgpsieve.NewGenerator(
		bgpsieve.NewExpander(pool),
		bgpsieve.DefaultTransformer(),
		bgpsieve.NewRenderer(reg),
		reg,
	)

	req := &bgpsieve.Request{
		Vendor:        bgpsieve.VendorJuniper,
		Generation:    bgpsieve.GenEACL,
		AddressFamily: bgpsieve.IPv4,
		Name:          "eltel/specifics",
		Objects:       []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.0.0/22"},
		Aggregate:     true,
		Match:         "community blackhole",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var out bytes.Buffer
	if _, err := gen.Generate(ctx, req, &out); err != nil {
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
