package irrdtest_test

import (
	"context"
	"fmt"
	"strings"

	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func ExampleNewServer() {

	server, err := irrdtest.NewServer()
	if err != nil {
		panic(err)
	}

	defer func() { _ = server.Close() }()

	server.SetFixture("RIPE", "!gas64500", "192.0.2.0/24", "198.51.100.0/24")

	client := irrd.NewClient(server.Addr())
	defer func() { _ = client.Close() }()

	responses, err := client.QueryBatch(context.Background(), &irrd.BatchRequest{
		Sources:  []string{"RIPE"},
		Commands: []string{"!gas64500"},
	})
	if err != nil {
		panic(err)
	}

	fmt.Println(strings.Join(responses[0].Tokens, " "))
	// Output:
	// 192.0.2.0/24 198.51.100.0/24
}
