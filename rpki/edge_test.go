package rpki

import (
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"
)

func TestTableBoundaryInputs(t *testing.T) {
	t.Parallel()
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	var empty *Table
	if empty.Len() != 0 || empty.All() != nil || empty.VRPsForASN(1) != nil || empty.Metadata().Source != "" ||
		empty.Validate(prefix, 1) != NotFound || empty.ValidateDetail(prefix, 1).State != NotFound {
		t.Fatal("nil table returned data")
	}
	table := NewTable([]VRP{{}, {Prefix: prefix, ASN: 1}}, nil)
	if table.Len() != 1 || table.Metadata().Malformed != 1 || table.VRPsForASN(0) != nil || ApplySLURM(table, nil) != table {
		t.Fatal("malformed input mishandled")
	}
	rows := table.VRPsForASN(1)
	if len(rows) != 1 || rows[0].Covers(netip.Prefix{}) || rows[0].Covers(netip.MustParsePrefix("::/0")) {
		t.Fatal(rows)
	}
	rows[0].ASN = 2
	if table.VRPsForASN(1)[0].ASN != 1 {
		t.Fatal("origin lookup exposed shared slice")
	}
	if new(Table).ValidateDetail(prefix, 1).State != NotFound || NotEvaluated.String() != "NotEvaluated" || State(255).String() != "Unknown" {
		t.Fatal("unexpected state")
	}
}

func TestValidatorMetadataFallback(t *testing.T) {
	t.Parallel()
	for _, stamp := range []string{"null", "-1", `"bad"`, `"2026-01-01T02:00:00+02:00"`} {
		doc := `{"metadata":{"generated":` + stamp + `},"roas":[{"prefix":"::/0","asn":1}]}`
		table, err := LoadJSON(strings.NewReader(doc), &LoadOptions{MaxAge: -1})
		if err != nil {
			t.Fatal(err)
		}
		generated := table.Metadata().GeneratedAt
		if strings.Contains(stamp, "2026") {
			if generated.Unix() != 1767225600 {
				t.Fatal(generated)
			}
		} else if !generated.IsZero() {
			t.Fatal(generated)
		}
	}
}

func TestBrokenValidatorInput(t *testing.T) {
	t.Parallel()
	if _, err := LoadJSON(iotest.ErrReader(io.ErrUnexpectedEOF), nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if _, err := LoadJSON(strings.NewReader("{}"), nil); !errors.Is(err, ErrInvalidVRP) {
		t.Fatal(err)
	}
	for _, entry := range []string{`"asn":null`, `"asn":-1`, `"asn":"AS"`, `"asn":1,"maxLength":129`} {
		if _, err := LoadJSON(strings.NewReader(`{"roas":[{"prefix":"::/0",`+entry+`}]}`), nil); !errors.Is(err, ErrInvalidVRP) {
			t.Fatalf("%s: %v", entry, err)
		}
	}
}

func TestLocalPolicyErrors(t *testing.T) {
	t.Parallel()
	if _, err := LoadSLURM(iotest.ErrReader(io.ErrUnexpectedEOF), 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if _, err := LoadSLURM(strings.NewReader("{}"), 1); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatal(err)
	}
	for _, field := range []string{
		`"validationOutputFilters":{"prefixFilters":[{}]}`,
		`"validationOutputFilters":{"prefixFilters":[{"prefix":"invalid"}]}`,
		`"validationOutputFilters":{"prefixFilters":[{"asn":"bad"}]}`,
		`"locallyAddedAssertions":{"prefixAssertions":[{"asn":null}]}`,
		`"locallyAddedAssertions":{"prefixAssertions":[{"asn":1,"prefix":"bad"}]}`,
		`"locallyAddedAssertions":{"prefixAssertions":[{"asn":1,"prefix":"::/0","maxPrefixLength":129}]}`,
	} {
		if _, err := LoadSLURM(strings.NewReader(`{"slurmVersion":1,`+field+`}`), 0); !errors.Is(err, ErrInvalidSLURM) {
			t.Fatalf("%s: %v", field, err)
		}
	}
}

func TestCoveringLookupWithoutConnection(t *testing.T) {
	t.Parallel()
	table, err := LoadFromIRRd(t.Context(), nil, IRRdOptions{})
	if err != nil || !table.Metadata().CoveringOnly || table.Len() != 0 {
		t.Fatal(err)
	}
	opts := IRRdOptions{Prefixes: []netip.Prefix{netip.MustParsePrefix("::/0")}}
	if table, err := LoadFromIRRd(t.Context(), nil, opts); err == nil || table != nil {
		t.Fatal("accepted lookup with no connection")
	}
}

func TestAdjacentRegistryRecords(t *testing.T) {

	t.Parallel()

	raw := "% header\nnoise\nroute: 192.0.2.0/24\norigin: AS1\nroute6: 2001:db8::/32\norigin: AS2"
	rows, bad := ParsePseudoObjects(raw)
	if len(rows) != 2 || bad != 0 {
		t.Fatalf("parsed %v, malformed %d", rows, bad)
	}
	if _, bad := ParsePseudoObjectTokens([]string{"origin:"}); bad != 1 {
		t.Fatalf("truncated origin, malformed %d", bad)
	}
	if _, err := parseCoveringRecords(strings.Fields(raw), rows[0].Prefix); err == nil {
		t.Fatal("accepted unrelated authorization")
	}
	ordered := deduplicatePrefixes([]netip.Prefix{rows[1].Prefix, rows[0].Prefix, rows[1].Prefix})
	if len(ordered) != 2 || ordered[0] != rows[0].Prefix {
		t.Fatal(ordered)
	}
}
