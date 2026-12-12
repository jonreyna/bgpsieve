package rpki_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/asn"

	"github.com/jonreyna/bgpsieve/rpki"
)

func TestTableMaxSafeLength(t *testing.T) {

	t.Parallel()

	table := rpki.NewTable([]rpki.VRP{
		{Prefix: netip.MustParsePrefix("198.51.100.0/22"), MaxLength: 23, ASN: 100},
		{Prefix: netip.MustParsePrefix("198.51.96.0/20"), MaxLength: 21, ASN: 100},
		{Prefix: netip.MustParsePrefix("198.51.100.0/22"), MaxLength: 24, ASN: 200},
		{Prefix: netip.MustParsePrefix("203.0.112.0/22"), MaxLength: 24, ASN: 0},
		{Prefix: netip.MustParsePrefix("192.0.2.128/26"), MaxLength: 26, ASN: 300},
		{Prefix: netip.MustParsePrefix("2001:db8:1::/48"), MaxLength: 48, ASN: 400},
	}, nil)

	cases := []struct {
		name    string
		table   *rpki.Table
		prefix  string
		origins []asn.ASN
		want    uint8
	}{
		{name: "largest_validating_max_length", table: table, prefix: "198.51.100.0/22", origins: []asn.ASN{100}, want: 23},
		{name: "any_listed_origin_counts", table: table, prefix: "198.51.100.0/22", origins: []asn.ASN{100, 200}, want: 24},
		{name: "unmatched_origin_stays_exact", table: table, prefix: "198.51.100.0/22", origins: []asn.ASN{999}, want: 22},
		{name: "covering_vrp_without_origins", table: table, prefix: "198.51.100.0/23", want: 23},
		{name: "as0_never_validates", table: table, prefix: "203.0.112.0/22", origins: []asn.ASN{0}, want: 22},
		{name: "inner_vrp_caps_one_short", table: table, prefix: "192.0.2.0/24", origins: []asn.ASN{300}, want: 25},
		{name: "no_vrp_anywhere_ipv4", table: table, prefix: "8.8.8.0/24", origins: []asn.ASN{15169}, want: 32},
		{name: "inner_vrp_caps_ipv6", table: table, prefix: "2001:db8::/32", origins: []asn.ASN{400}, want: 47},
		{name: "host_route_uncovered", table: table, prefix: "192.0.2.1/32", want: 32},
		{name: "nil_table_ipv6", prefix: "2001:db8::/32", want: 128},
		{name: "invalid_prefix", table: table, want: 0},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			var p netip.Prefix
			if test.prefix != "" {
				p = netip.MustParsePrefix(test.prefix)
			}

			if got := test.table.MaxSafeLength(p, test.origins); got != test.want {
				t.Errorf("MaxSafeLength(%s, %v) = %d, want %d", test.prefix, test.origins, got, test.want)
			}
		})
	}
}

func TestTableCheckFreshness(t *testing.T) {

	t.Parallel()

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	vrps := []rpki.VRP{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), ASN: 100}}

	cases := []struct {
		name      string
		meta      rpki.Metadata
		maxAge    time.Duration
		wantStale bool
	}{
		{name: "fresh_export_time", meta: rpki.Metadata{GeneratedAt: now.Add(-time.Hour)}, maxAge: 24 * time.Hour},
		{name: "old_export_time", meta: rpki.Metadata{GeneratedAt: now.Add(-25 * time.Hour)}, maxAge: 24 * time.Hour, wantStale: true},
		{name: "modified_time_when_no_export_time", meta: rpki.Metadata{ModifiedAt: now.Add(-time.Hour)}, maxAge: 24 * time.Hour},
		{
			name:      "export_time_wins_over_modified_time",
			meta:      rpki.Metadata{GeneratedAt: now.Add(-25 * time.Hour), ModifiedAt: now},
			maxAge:    24 * time.Hour,
			wantStale: true,
		},
		{name: "load_time_alone_is_not_a_data_time", meta: rpki.Metadata{LoadedAt: now}, maxAge: 24 * time.Hour, wantStale: true},
		{name: "small_clock_skew_tolerated", meta: rpki.Metadata{GeneratedAt: now.Add(4 * time.Minute)}, maxAge: 24 * time.Hour},
		{name: "future_time_rejected", meta: rpki.Metadata{GeneratedAt: now.Add(6 * time.Minute)}, maxAge: 24 * time.Hour, wantStale: true},
		{name: "no_max_age_skips_check", meta: rpki.Metadata{}, maxAge: 0},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			err := rpki.NewTable(vrps, &test.meta).CheckFreshness(now, test.maxAge)
			if got := errors.Is(err, rpki.ErrStaleData); got != test.wantStale {
				t.Errorf("CheckFreshness error = %v, want stale %v", err, test.wantStale)
			}
		})
	}
}
