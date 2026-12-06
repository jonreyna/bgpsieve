package rpki_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
	"github.com/jonreyna/bgpsieve/rpki"
)

func TestLoadJSONFormatsAndBounds(t *testing.T) {

	t.Parallel()

	fixedNow := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	t.Run("rpki_client_json_with_int_asn_and_buildtime", func(t *testing.T) {
		t.Parallel()

		payload := `{
			"metadata": { "buildmachine": "host", "buildtime": "2026-12-05T17:00:00Z", "vrps": 2 },
			"roas": [
				{ "asn": 13335, "prefix": "1.1.1.0/24", "maxLength": 24, "ta": "apnic" },
				{ "asn": 0, "prefix": "198.18.0.0/15", "maxLength": 24, "ta": "arin" }
			]
		}`

		tbl, err := rpki.LoadJSON(strings.NewReader(payload), &rpki.LoadOptions{Now: nowFn})
		if err != nil {
			t.Fatalf("LoadJSON error: %v", err)
		}

		if tbl.Len() != 2 || tbl.Metadata().Malformed != 0 {
			t.Fatalf("len=%d malformed=%d, want 2, 0", tbl.Len(), tbl.Metadata().Malformed)
		}

		if got := tbl.Validate(netip.MustParsePrefix("1.1.1.0/24"), 13335); got != rpki.Valid {
			t.Errorf("1.1.1.0/24 AS13335 = %s, want Valid", got)
		}

		if got := tbl.Validate(netip.MustParsePrefix("198.18.1.0/24"), 13335); got != rpki.Invalid {
			t.Errorf("AS0 covered prefix = %s, want Invalid", got)
		}
	})

	t.Run("routinator_json_and_jsonext_and_ripe_missing_maxlen", func(t *testing.T) {
		t.Parallel()

		payload := `{
			"metadata": { "generated": 1796490000 },
			"roas": [
				{ "asn": "AS13335", "prefix": "1.0.0.0/24", "maxLength": 24, "ta": "apnic", "vrps": [{"uri": "rsync://example"}] },
				{ "asn": "AS64500", "prefix": "2001:db8::/32", "ta": "ripe" },
				{ "asn": "AS100", "prefix": "192.0.2.0/24", "maxLength": 20, "ta": "bad-short" },
				{ "asn": "AS100", "prefix": "192.0.2.0/24", "maxLength": 33, "ta": "bad-long" },
				{ "asn": "AS100", "prefix": "192.0.2.0/24", "maxLength": 0, "ta": "bad-zero" },
				{ "asn": "not-an-asn", "prefix": "192.0.2.0/24", "maxLength": 24 }
			]
		}`

		tbl, err := rpki.LoadJSON(strings.NewReader(payload), &rpki.LoadOptions{Now: nowFn, MaxAge: -1})
		if err != nil {
			t.Fatalf("LoadJSON error: %v", err)
		}

		if tbl.Len() != 2 || tbl.Metadata().Malformed != 4 {
			t.Fatalf("len=%d malformed=%d, want 2, 4", tbl.Len(), tbl.Metadata().Malformed)
		}

		// Missing maxLength defaults to prefix length (32).
		if got := tbl.Validate(netip.MustParsePrefix("2001:db8::/32"), 64500); got != rpki.Valid {
			t.Errorf("2001:db8::/32 = %s, want Valid", got)
		}

		if got := tbl.Validate(netip.MustParsePrefix("2001:db8::/33"), 64500); got != rpki.Invalid {
			t.Errorf("2001:db8::/33 = %s, want Invalid", got)
		}
	})

	t.Run("stale_data_rejected_from_metadata_and_file_mtime", func(t *testing.T) {
		t.Parallel()

		staleJSON := `{"metadata": {"buildtime": "2026-12-03T00:00:00Z"}, "roas": [{"asn": 100, "prefix": "192.0.2.0/24", "maxLength": 24}]}`
		if _, err := rpki.LoadJSON(strings.NewReader(staleJSON), &rpki.LoadOptions{Now: nowFn, MaxAge: 24 * time.Hour}); !errors.Is(err, rpki.ErrStaleData) {
			t.Fatalf("expected ErrStaleData for old metadata timestamp, got %v", err)
		}

		// No metadata timestamp -> falls back to file modification time.
		p := filepath.Join(t.TempDir(), "vrps.json")
		if err := os.WriteFile(p, []byte(`{"roas": [{"asn": 100, "prefix": "192.0.2.0/24", "maxLength": 24}]}`), 0o600); err != nil {
			t.Fatalf("write vrp file: %v", err)
		}

		oldTime := fixedNow.Add(-48 * time.Hour)
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatalf("chtimes: %v", err)
		}

		if _, err := rpki.LoadFile(p, &rpki.LoadOptions{Now: nowFn, MaxAge: 24 * time.Hour}); !errors.Is(err, rpki.ErrStaleData) {
			t.Fatalf("expected ErrStaleData for old file mtime, got %v", err)
		}
	})

	t.Run("size_and_entry_caps_enforced", func(t *testing.T) {
		t.Parallel()

		payload := `{"roas": [{"asn": 100, "prefix": "192.0.2.0/24", "maxLength": 24}, {"asn": 200, "prefix": "198.51.100.0/24", "maxLength": 24}]}`
		if _, err := rpki.LoadJSON(strings.NewReader(payload), &rpki.LoadOptions{MaxBytes: 32}); !errors.Is(err, rpki.ErrPayloadTooLarge) {
			t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
		}

		if _, err := rpki.LoadJSON(strings.NewReader(payload), &rpki.LoadOptions{MaxVRPs: 1}); !errors.Is(err, rpki.ErrTooManyVRPs) {
			t.Fatalf("expected ErrTooManyVRPs, got %v", err)
		}
	})
}

func TestSLURMLoadAndApply(t *testing.T) {

	t.Parallel()

	base := rpki.NewTable([]rpki.VRP{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), MaxLength: 24, ASN: 100},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), MaxLength: 24, ASN: 200},
		{Prefix: netip.MustParsePrefix("198.51.100.128/25"), MaxLength: 25, ASN: 201},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), MaxLength: 24, ASN: 300},
	}, nil)

	slurmJSON := `{
		"slurmVersion": 1,
		"validationOutputFilters": {
			"prefixFilters": [
				{ "asn": 100, "comment": "drop all AS100" },
				{ "prefix": "198.51.100.0/24", "comment": "drop 198.51.100.0/24 and specifics" },
				{ "prefix": "203.0.113.0/24", "asn": 999, "comment": "both must match; does not drop AS300" }
			]
		},
		"locallyAddedAssertions": {
			"prefixAssertions": [
				{ "asn": 100, "prefix": "192.0.2.0/24", "maxPrefixLength": 25, "comment": "override filtered AS100 with /25" },
				{ "asn": 64500, "prefix": "2001:db8::/32" }
			]
		}
	}`

	s, err := rpki.LoadSLURM(strings.NewReader(slurmJSON), 0)
	if err != nil {
		t.Fatalf("LoadSLURM error: %v", err)
	}

	merged := rpki.ApplySLURM(base, s)
	if merged.Metadata().SLURMFiltered != 3 || merged.Metadata().SLURMAdded != 2 {
		t.Fatalf("SLURM counts = filtered:%d added:%d, want 3, 2", merged.Metadata().SLURMFiltered, merged.Metadata().SLURMAdded)
	}

	// AS100 /25 is now Valid (assertion ran after filter).
	if got := merged.Validate(netip.MustParsePrefix("192.0.2.0/25"), 100); got != rpki.Valid {
		t.Errorf("SLURM assertion 192.0.2.0/25 AS100 = %s, want Valid", got)
	}

	// 198.51.100.0/24 and 198.51.100.128/25 were filtered out -> NotFound.
	if got := merged.Validate(netip.MustParsePrefix("198.51.100.0/24"), 200); got != rpki.NotFound {
		t.Errorf("filtered 198.51.100.0/24 = %s, want NotFound", got)
	}

	if got := merged.Validate(netip.MustParsePrefix("198.51.100.128/25"), 201); got != rpki.NotFound {
		t.Errorf("filtered specific 198.51.100.128/25 = %s, want NotFound", got)
	}

	// 203.0.113.0/24 AS300 stayed because ASN+prefix filter had asn 999.
	if got := merged.Validate(netip.MustParsePrefix("203.0.113.0/24"), 300); got != rpki.Valid {
		t.Errorf("unmatched dual filter 203.0.113.0/24 AS300 = %s, want Valid", got)
	}

	// Unsupported version rejected.
	if _, err := rpki.LoadSLURM(strings.NewReader(`{"slurmVersion": 2}`), 0); !errors.Is(err, rpki.ErrInvalidSLURM) {
		t.Fatalf("expected ErrInvalidSLURM for slurmVersion=2, got %v", err)
	}
}

func TestIRRdRPKIPseudoObjects(t *testing.T) {

	t.Parallel()

	t.Run("parse_rpsl_pseudo_objects_with_max_length", func(t *testing.T) {
		t.Parallel()

		rpsl := `
route:          192.0.2.0/24
origin:         AS100
max-length:     25
source:         RPKI

route6:         2001:db8::/32
origin:         AS64500
max-length:     48
source:         RPKI

route:          198.51.100.0/24
origin:         AS200
max-length:     20
source:         RPKI
`

		vrps, bad := rpki.ParsePseudoObjects(rpsl)
		if len(vrps) != 2 || bad != 1 {
			t.Fatalf("len(vrps)=%d bad=%d, want 2, 1", len(vrps), bad)
		}

		tbl := rpki.NewTable(vrps, &rpki.Metadata{Malformed: bad})
		if got := tbl.Validate(netip.MustParsePrefix("192.0.2.0/25"), 100); got != rpki.Valid {
			t.Errorf("192.0.2.0/25 AS100 = %s, want Valid", got)
		}

		if got := tbl.Validate(netip.MustParsePrefix("2001:db8:1::/48"), 64500); got != rpki.Valid {
			t.Errorf("2001:db8:1::/48 AS64500 = %s, want Valid", got)
		}
	})

	t.Run("load_from_irrd_rpki_source", func(t *testing.T) {
		t.Parallel()

		srv, err := irrdtest.NewServer()
		if err != nil {
			t.Fatalf("start mock irrd: %v", err)
		}

		t.Cleanup(func() { _ = srv.Close() })

		srv.SetFixture("RPKI", "!r192.0.2.0/25,L", "192.0.2.0/24")
		srv.SetFixture("RPKI", "!mroute,192.0.2.0/24",
			"route:", "192.0.2.0/24",
			"origin:", "AS100",
			"max-length:", "25",
			"source:", "RPKI",
		)

		pool := irrd.NewPool(nil)
		t.Cleanup(func() { _ = pool.Close() })

		tbl, err := rpki.LoadFromIRRd(context.Background(), pool, "local", srv.Addr(), []netip.Prefix{
			netip.MustParsePrefix("192.0.2.0/25"),
		})
		if err != nil {
			t.Fatalf("LoadFromIRRd error: %v", err)
		}

		if got := tbl.Validate(netip.MustParsePrefix("192.0.2.0/25"), 100); got != rpki.Valid {
			t.Errorf("LoadFromIRRd 192.0.2.0/25 AS100 = %s, want Valid", got)
		}

		if got := tbl.Validate(netip.MustParsePrefix("192.0.2.0/25"), 999); got != rpki.Invalid {
			t.Errorf("LoadFromIRRd 192.0.2.0/25 AS999 = %s, want Invalid", got)
		}
	})
}
