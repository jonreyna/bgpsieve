package expand

import (
	"context"
	"errors"
	"testing"

	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
	"github.com/jonreyna/bgpsieve/radix"
)

func TestIsSubSetTokenRejectsNonASSetTokens(t *testing.T) {

	t.Parallel()

	cases := []struct {
		tok  string
		want bool
	}{
		{tok: "AS-ELTEL", want: true},
		{tok: "as-customers", want: true},
		{tok: "AS20597:AS-CUSTOMERS", want: true},
		{tok: "as123:as-foo-bar", want: true},
		{tok: "RS-ELTEL", want: false},
		{tok: "AS20597:RS-ROUTES", want: false},
		{tok: "2001:db8::/32", want: false},
		{tok: "2001:db8::1", want: false},
		{tok: "AS-", want: false},
		{tok: "AS20597", want: false},
		{tok: "junk-token", want: false},
		{tok: "", want: false},
	}

	for _, test := range cases {
		t.Run(test.tok, func(t *testing.T) {

			t.Parallel()
			if got := isSubSetToken(test.tok); got != test.want {
				t.Errorf("isSubSetToken(%q) = %v, want %v", test.tok, got, test.want)
			}
		})
	}
}

func TestDuplicateStaticRangesEnforceCumulativeBudget(t *testing.T) {

	t.Parallel()

	eng := NewEngine(nil)
	query := &Query{
		Objects:                  []string{"192.0.2.0/24^25-26", "192.0.2.0/24^25-26"},
		ExpandPrefixes:           true,
		MaxExpandedRangePrefixes: 8,
	}

	if _, err := eng.Expand(context.Background(), query); !errors.Is(err, radix.ErrRangeTooLarge) {
		t.Fatalf("err = %v, want radix.ErrRangeTooLarge on duplicate range budget exhaustion", err)
	}
}

func TestBFSHandlesDirtyRouteSetAndIPv6MembersWithoutAbort(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("", "!iAS-DIRTY", "AS20597", "RS-DIRTY", "2001:db8::/32", "AS20597:RS-ROUTES")
	srv.SetFixture("", "!gas20597", "81.9.0.0/24")

	eng := NewEngine(irrd.QuerierFunc(func(ctx context.Context, req *irrd.BatchRequest) ([]irrd.Response, error) {

		for _, cmd := range req.Commands {
			if cmd == "!iRS-DIRTY" || cmd == "!i2001:db8::/32" || cmd == "!iAS20597:RS-ROUTES" {
				t.Errorf("BFS misclassified non-AS-SET token as sub-AS-SET query: %q", cmd)
			}
		}

		c := irrd.NewClient(srv.Addr(), irrd.WithSources(req.Sources...))
		defer func() { _ = c.Close() }()
		return c.QueryBatch(ctx, req)
	}))

	res, err := eng.Expand(context.Background(), &Query{
		Addr:           srv.Addr(),
		Objects:        []string{"AS-DIRTY"},
		MaxDepth:       2,
		ExpandPrefixes: true,
		IncludeV4:      true,
	})

	if err != nil {
		t.Fatalf("Expand dirty AS-SET failed: %v", err)
	}

	if res.V4 == nil || res.V4.Len() != 1 {
		t.Fatalf("V4 len = %v, want 1", res.V4)
	}
}
