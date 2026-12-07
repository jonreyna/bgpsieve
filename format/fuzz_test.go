package format_test

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/radix"
)

func FuzzCustomFormat(f *testing.F) {

	seeds := []string{
		"",
		"x",
		"%",
		`\\`,
		`%n/%l\n`,
		`%N\t%r/%l mask=%m inv=%i %%\n`,
		"%n/%l; ",
		"%z",
		`%n\`,
		`\t%N %n %l %m %i`,
	}

	for _, s := range seeds {
		f.Add(s)
	}

	v4 := radix.NewTree(false)
	v4.Insert(netip.MustParsePrefix("192.0.2.0/24"))
	v6 := radix.NewTree(true)
	v6.Insert(netip.MustParsePrefix("2001:db8::/32"))
	res := &format.Result{V4: v4, V6: v6}

	f.Fuzz(func(t *testing.T, pattern string) {

		custom, err := format.CompileCustom(pattern)
		if err != nil {
			return
		}

		var buf bytes.Buffer
		if err := custom.Format(context.Background(), &buf, res, &format.Options{
			Name:    "FUZZ",
			MixedAF: true,
		}); err != nil {
			t.Fatalf("compiled pattern %q failed Format: %v", pattern, err)
		}

		if !strings.HasSuffix(buf.String(), "\n") {
			t.Fatalf("compiled pattern %q output did not end with newline: %q", pattern, buf.String())
		}
	})
}
