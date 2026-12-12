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

	"github.com/jonreyna/bgpsieve/asn"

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
		prefix := filepath.Join(t.TempDir(), "vrps.json")
		if err := os.WriteFile(prefix, []byte(`{"roas": [{"asn": 100, "prefix": "192.0.2.0/24", "maxLength": 24}]}`), 0o600); err != nil {
			t.Fatalf("write vrp file: %v", err)
		}

		oldTime := fixedNow.Add(-48 * time.Hour)
		if err := os.Chtimes(prefix, oldTime, oldTime); err != nil {
			t.Fatalf("chtimes: %v", err)
		}

		if _, err := rpki.LoadFile(context.Background(), prefix, &rpki.LoadOptions{Now: nowFn, MaxAge: 24 * time.Hour}); !errors.Is(err, rpki.ErrStaleData) {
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

}

func TestLoadJSONRejectsTablesWithoutVRPs(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name    string
		payload string
	}{
		{name: "empty_roas", payload: `{"roas": []}`},
		{name: "every_entry_malformed", payload: `{"roas": [{"prefix": "nope", "asn": 1}, {"prefix": "192.0.2.0/24", "asn": "x"}]}`},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			_, err := rpki.LoadJSON(strings.NewReader(test.payload), &rpki.LoadOptions{MaxAge: -1})
			if !errors.Is(err, rpki.ErrInvalidVRP) {
				t.Errorf("LoadJSON error = %v, want ErrInvalidVRP", err)
			}
		})
	}
}

func TestLoadSLURMRejectsBadDocuments(t *testing.T) {

	t.Parallel()

	const filters = `"validationOutputFilters": {"prefixFilters": [], "bgpsecFilters": []}`
	assertions := func(body string) string {
		return `{"slurmVersion": 1, ` + filters + `, "locallyAddedAssertions": {"prefixAssertions": [` + body + `], "bgpsecAssertions": []}}`
	}

	cases := []struct {
		name    string
		doc     string
		wantErr string
	}{
		{name: "rfc8416_document_with_bgpsec_members", doc: assertions(`{"asn": 100, "prefix": "192.0.2.0/24"}`)},
		{
			name:    "unknown_top_level_member",
			doc:     `{"slurmVersion": 1, "validationOutputFilter": {}}`,
			wantErr: `unknown field "validationOutputFilter"`,
		},
		{
			name:    "misspelled_assertion_member",
			doc:     assertions(`{"asn": 100, "prefix": "192.0.2.0/24", "maxPrefixLen": 25}`),
			wantErr: `unknown field "maxPrefixLen"`,
		},
		{
			name:    "data_after_document",
			doc:     assertions(`{"asn": 100, "prefix": "192.0.2.0/24"}`) + ` {}`,
			wantErr: "data after the SLURM document",
		},
		{
			name:    "max_prefix_length_shorter_than_prefix",
			doc:     assertions(`{"asn": 100, "prefix": "192.0.2.0/24", "maxPrefixLength": 23}`),
			wantErr: "maxPrefixLength 23 is shorter than prefix 192.0.2.0/24",
		},
		{
			name:    "max_prefix_length_past_ipv4",
			doc:     assertions(`{"asn": 100, "prefix": "192.0.2.0/24", "maxPrefixLength": 64}`),
			wantErr: "maxPrefixLength 64 exceeds 32 for prefix 192.0.2.0/24",
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			_, err := rpki.LoadSLURM(strings.NewReader(test.doc), 0)
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("LoadSLURM error: %v", err)
				}

				return
			}

			if !errors.Is(err, rpki.ErrInvalidSLURM) || !strings.Contains(err.Error(), test.wantErr) {
				t.Errorf("LoadSLURM error = %v, want ErrInvalidSLURM containing %q", err, test.wantErr)
			}
		})
	}
}

func TestApplySLURMCountsOnlyNewAssertions(t *testing.T) {

	t.Parallel()

	existing := rpki.VRP{Prefix: netip.MustParsePrefix("192.0.2.0/24"), MaxLength: 24, ASN: 100, TA: "arin"}
	newVRP := func(prefix string, maxLength uint8, originNumber asn.ASN) rpki.VRP {
		return rpki.VRP{Prefix: netip.MustParsePrefix(prefix), MaxLength: maxLength, ASN: originNumber, TA: "slurm"}
	}

	cases := []struct {
		name       string
		assertions []rpki.VRP
		wantAdded  int
		wantLen    int
	}{
		{name: "new_assertion", assertions: []rpki.VRP{newVRP("198.51.100.0/24", 24, 200)}, wantAdded: 1, wantLen: 2},
		{name: "same_as_held_vrp", assertions: []rpki.VRP{newVRP("192.0.2.0/24", 24, 100)}, wantAdded: 0, wantLen: 1},
		{
			name:       "repeated_assertion",
			assertions: []rpki.VRP{newVRP("198.51.100.0/24", 24, 200), newVRP("198.51.100.0/24", 24, 200)},
			wantAdded:  1,
			wantLen:    2,
		},
		{name: "longer_max_length_is_new", assertions: []rpki.VRP{newVRP("192.0.2.0/24", 25, 100)}, wantAdded: 1, wantLen: 2},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			merged := rpki.ApplySLURM(rpki.NewTable([]rpki.VRP{existing}, nil), &rpki.SLURM{PrefixAssertions: test.assertions})
			if got := merged.Metadata().SLURMAdded; got != test.wantAdded {
				t.Errorf("SLURMAdded = %d, want %d", got, test.wantAdded)
			}

			if got := merged.Len(); got != test.wantLen {
				t.Errorf("Len = %d, want %d", got, test.wantLen)
			}
		})
	}
}

func TestLoadFilesHonorContext(t *testing.T) {

	t.Parallel()

	dir := t.TempDir()
	vrpPath := filepath.Join(dir, "vrps.json")
	slurmPath := filepath.Join(dir, "slurm.json")
	vrps := `{"metadata": {"buildtime": "2026-12-06T00:00:00Z"}, "roas": [{"asn": "AS100", "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "arin"}]}`
	slurm := `{"slurmVersion": 1, "validationOutputFilters": {"prefixFilters": [], "bgpsecFilters": []},
		"locallyAddedAssertions": {"prefixAssertions": [{"asn": 200, "prefix": "198.51.100.0/24"}], "bgpsecAssertions": []}}`

	for path, body := range map[string]string{vrpPath: vrps, slurmPath: slurm} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	load := map[string]func(ctx context.Context) error{
		"vrp_file": func(ctx context.Context) error {
			_, err := rpki.LoadFile(ctx, vrpPath, &rpki.LoadOptions{MaxAge: -1})
			return err
		},
		"slurm_file": func(ctx context.Context) error {
			_, err := rpki.LoadSLURMFile(ctx, slurmPath, 0)
			return err
		},
	}

	cases := []struct {
		name    string
		loader  string
		cancel  bool
		wantErr error
	}{
		{name: "vrp_file_loads", loader: "vrp_file"},
		{name: "vrp_file_stops_when_context_ends", loader: "vrp_file", cancel: true, wantErr: context.Canceled},
		{name: "slurm_file_loads", loader: "slurm_file"},
		{name: "slurm_file_stops_when_context_ends", loader: "slurm_file", cancel: true, wantErr: context.Canceled},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			if test.cancel {
				cancel()
			}

			if err := load[test.loader](ctx); !errors.Is(err, test.wantErr) {
				t.Fatalf("%s error = %v, want %v", test.loader, err, test.wantErr)
			}
		})
	}
}
