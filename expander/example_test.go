package expander_test

import (
	"context"
	"fmt"

	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/irrd"
)

func ExampleEngine_Expand() {

	// Stub IRRd querier returning an AS-SET and its IPv4 routes.
	stub := irrd.QuerierFunc(func(_ context.Context, req *irrd.BatchRequest) ([]irrd.Response, error) {
		resps := make([]irrd.Response, len(req.Commands))
		for i, cmd := range req.Commands {
			switch cmd {
			case "!iAS-EXAMPLE,1":
				resps[i] = irrd.Response{Code: 'A', Tokens: []string{"AS20597", "AS34102"}}

			case "!gas20597":
				resps[i] = irrd.Response{Code: 'A', Tokens: []string{"192.0.2.0/24"}}

			case "!gas34102":
				resps[i] = irrd.Response{Code: 'A', Tokens: []string{"198.51.100.0/24"}}

			default:
				resps[i] = irrd.Response{Code: 'D'}
			}
		}

		return resps, nil
	})

	eng := expander.NewEngine(stub)
	res, err := eng.Expand(context.Background(), &expander.Query{
		Objects:        []string{"AS-EXAMPLE"},
		ExpandPrefixes: true,
	})

	if err != nil {
		panic(err)
	}

	fmt.Printf("ASNs: %d, IRRd queries: %d\n", res.ASNs.Len(), res.IRRdQueries)
	for entry := range res.V4.Entries() {
		fmt.Println(entry.Prefix)
	}

	// Output:
	// ASNs: 2, IRRd queries: 3
	// 192.0.2.0/24
	// 198.51.100.0/24
}
