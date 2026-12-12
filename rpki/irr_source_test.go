package rpki_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve/asn"

	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
	"github.com/jonreyna/bgpsieve/rpki"
)

// newPseudoObject returns an RPKI pseudo-object in the form IRRd 4 serves
// from source RPKI, copied from a live rr.ntt.net reply.
func newPseudoObject(class, prefix, origin, maxLength string) string {

	return fmt.Sprintf(`%s:          %s
descr:          RPKI ROA for %s / %s
remarks:        This %s route object represents routing data retrieved
                from the RPKI. This route object is the result of an automated
                RPKI-to-IRR conversion process performed by IRRd.
max-length:     %s
origin:         %s
source:         RPKI  # Trust Anchor: apnic
`, class, prefix, prefix, origin, origin, maxLength, origin)
}

func newIRRVRP(prefix string, maxLength uint8, originNumber asn.ASN) rpki.VRP {
	return rpki.VRP{Prefix: netip.MustParsePrefix(prefix), MaxLength: maxLength, ASN: originNumber, TA: "RPKI"}
}

func TestLoadFromIRRd(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name          string
		objects       []string
		errorReplies  map[string]string
		prefixes      []string
		wantVRPs      []rpki.VRP
		wantMalformed int
		wantErr       bool
	}{
		{
			name:     "ipv4_object_with_max_length",
			objects:  []string{newPseudoObject("route", "192.0.0.0/22", "AS100", "24")},
			prefixes: []string{"192.0.2.0/24"},
			wantVRPs: []rpki.VRP{newIRRVRP("192.0.0.0/22", 24, 100)},
		},
		{
			name:     "ipv6_object_with_max_length",
			objects:  []string{newPseudoObject("route6", "2001:db8::/32", "AS64500", "48")},
			prefixes: []string{"2001:db8:1::/48"},
			wantVRPs: []rpki.VRP{newIRRVRP("2001:db8::/32", 48, 64500)},
		},
		{
			name: "every_covering_object_and_no_other",
			objects: []string{
				newPseudoObject("route", "192.0.0.0/16", "AS200", "16"),
				newPseudoObject("route", "192.0.2.0/24", "AS100", "24"),
				newPseudoObject("route", "198.51.100.0/24", "AS300", "24"),
			},
			prefixes: []string{"192.0.2.0/24"},
			wantVRPs: []rpki.VRP{newIRRVRP("192.0.0.0/16", 16, 200), newIRRVRP("192.0.2.0/24", 24, 100)},
		},
		{
			name:     "shared_cover_loaded_once",
			objects:  []string{newPseudoObject("route", "192.0.0.0/22", "AS100", "24")},
			prefixes: []string{"192.0.2.0/24", "192.0.3.0/24", "192.0.2.0/24"},
			wantVRPs: []rpki.VRP{newIRRVRP("192.0.0.0/22", 24, 100)},
		},
		{
			name:     "no_covering_roa_is_empty",
			objects:  []string{newPseudoObject("route", "198.51.100.0/24", "AS300", "24")},
			prefixes: []string{"203.0.113.0/24"},
		},
		{
			name:          "malformed_max_length_rejected",
			objects:       []string{newPseudoObject("route", "192.0.2.0/24", "AS100", "x")},
			prefixes:      []string{"192.0.2.0/24"},
			wantMalformed: 1, wantErr: true,
		},
		{
			name:         "error_reply_fails",
			objects:      []string{newPseudoObject("route", "192.0.2.0/24", "AS100", "24")},
			errorReplies: map[string]string{"!r192.0.2.0/24,L": "F internal error"},
			prefixes:     []string{"192.0.2.0/24"},
			wantErr:      true,
		},
		{
			name:         "multiple_keys_reply_fails",
			errorReplies: map[string]string{"!r192.0.2.0/24,L": "E multiple keys"},
			prefixes:     []string{"192.0.2.0/24"},
			wantErr:      true,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			srv, err := irrdtest.NewServer()
			if err != nil {
				t.Fatalf("start mock irrd: %v", err)
			}

			t.Cleanup(func() { _ = srv.Close() })

			for _, obj := range test.objects {
				if setErr := srv.SetRouteObject("RPKI", obj); setErr != nil {
					t.Fatalf("SetRouteObject: %v", setErr)
				}
			}

			srv.SetFaults(irrdtest.FaultConfig{ErrorReplies: test.errorReplies})

			pool := irrd.NewPool(nil)
			t.Cleanup(func() { _ = pool.Close() })

			prefixes := make([]netip.Prefix, len(test.prefixes))
			for i, p := range test.prefixes {
				prefixes[i] = netip.MustParsePrefix(p)
			}

			tbl, err := rpki.LoadFromIRRd(context.Background(), pool, rpki.IRRdOptions{
				Backend: "local", Addr: srv.Addr(), Prefixes: prefixes,
			})
			if test.wantErr {
				if test.wantMalformed > 0 {
					if !errors.Is(err, irrd.ErrMalformedReply) {
						t.Fatalf("expected malformed reply, got %v", err)
					}
					return
				}
				if _, ok := errors.AsType[*irrd.ErrorProtocol](err); !ok {
					t.Fatalf("LoadFromIRRd error = %v, want an IRRd protocol error", err)
				}

				return
			}

			if err != nil {
				t.Fatalf("LoadFromIRRd error: %v", err)
			}

			if got := tbl.All(); !slices.Equal(got, test.wantVRPs) {
				t.Errorf("VRPs = %v, want %v", got, test.wantVRPs)
			}

			if got := tbl.Metadata().Malformed; got != test.wantMalformed {
				t.Errorf("Malformed = %d, want %d", got, test.wantMalformed)
			}

			for _, q := range srv.RecordedQueries() {
				if strings.HasPrefix(q, "!m") {
					t.Errorf("sent %q; IRRd 4 keys route objects by prefix and origin, so it can't answer", q)
				}
			}
		})
	}
}
