package bgpsieve_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
	"github.com/jonreyna/bgpsieve/radix"
)

func TestRequestValidateMatrix(t *testing.T) {

	t.Parallel()

	var nilReq *bgpsieve.Request
	if err := nilReq.Validate(nil); !errors.Is(err, bgpsieve.ErrNilRequest) {
		t.Fatalf("nil Validate err = %v, want ErrNilRequest", err)
	}

	validCases := []struct {
		name string
		req  bgpsieve.Request
	}{
		{
			name: "defaults",
			req:  bgpsieve.Request{Objects: []string{"192.0.2.0/24"}},
		},
		{
			name: "juniper_eacl_mixed_agg_match",
			req: bgpsieve.Request{
				Vendor:        bgpsieve.VendorJuniper,
				Generation:    bgpsieve.GenEACL,
				AddressFamily: bgpsieve.Mixed,
				Objects:       []string{"AS-ELTEL"},
				Aggregate:     true,
				Match:         "community blackhole",
			},
		},
		{
			name: "juniper_prefix_hyperaggregate_allowed",
			req: bgpsieve.Request{
				Vendor:         bgpsieve.VendorJuniper,
				Generation:     bgpsieve.GenPrefixList,
				Objects:        []string{"192.0.2.0/24"},
				HyperAggregate: true,
			},
		},
		{
			name: "cisco_aspath_v6_with_validate",
			req: bgpsieve.Request{
				Vendor:        bgpsieve.VendorCisco,
				Generation:    bgpsieve.GenASPath,
				AddressFamily: bgpsieve.IPv6,
				ASNumber:      20597,
				ValidateASNs:  true,
				Objects:       []string{"AS-ELTEL"},
			},
		},
		{
			name: "custom_format_valid",
			req: bgpsieve.Request{
				Vendor:       bgpsieve.VendorFormat,
				CustomFormat: `%n/%l\n`,
				Objects:      []string{"192.0.2.0/24"},
			},
		},
		{
			name: "bgpq4_custom_format_aggregate",
			req: bgpsieve.Request{
				Compat:       bgpsieve.CompatBgpq4,
				Vendor:       bgpsieve.VendorFormat,
				CustomFormat: `%n/%l\n`,
				Aggregate:    true,
				Objects:      []string{"192.0.2.0/24"},
			},
		},
		{
			name: "juniper_origin_as_list",
			req: bgpsieve.Request{
				Compat:     bgpsieve.CompatBgpq4,
				Vendor:     bgpsieve.VendorJuniper,
				Generation: bgpsieve.GenASList,
				ASNumber:   100,
				Objects:    []string{"AS-A"},
			},
		},
	}

	for _, test := range validCases {
		t.Run("valid_"+test.name, func(t *testing.T) {

			t.Parallel()
			if err := test.req.Validate(nil); err != nil {
				t.Fatalf("unexpected Validate error: %v", err)
			}
		})
	}

	invalidCases := []struct {
		name      string
		req       bgpsieve.Request
		wantField string
		wantErr   error
	}{
		{
			name:      "unknown_af",
			req:       bgpsieve.Request{AddressFamily: "ipx", Objects: []string{"192.0.2.0/24"}},
			wantField: "address_family",
		},
		{
			name:      "unknown_compat",
			req:       bgpsieve.Request{Compat: "bgpq5", Objects: []string{"192.0.2.0/24"}},
			wantField: "compat",
		},
		{
			name:      "bgpq4_juniper_asset_rejected",
			req:       bgpsieve.Request{Compat: bgpsieve.CompatBgpq4, Vendor: bgpsieve.VendorJuniper, Generation: bgpsieve.GenASSet, Objects: []string{"AS-A"}},
			wantField: "generation",
		},
		{
			name:      "arista_eacl_v6_rejected",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorArista, Generation: bgpsieve.GenEACL, AddressFamily: bgpsieve.IPv6, Objects: []string{"2001:db8::/32"}},
			wantField: "address_family",
		},
		{
			name:      "juniper_aslist_zero_asn",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Generation: bgpsieve.GenASList, ASNumber: 0, Objects: []string{"AS-A"}},
			wantField: "as_number",
		},
		{
			name:      "unknown_vendor",
			req:       bgpsieve.Request{Vendor: "nosuch", Objects: []string{"192.0.2.0/24"}},
			wantField: "vendor",
			wantErr:   format.ErrUnsupportedVendor,
		},
		{
			name:      "unsupported_generation",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorBIRD, Generation: bgpsieve.GenEACL, Objects: []string{"192.0.2.0/24"}},
			wantField: "generation",
			wantErr:   format.ErrUnsupportedGeneration,
		},
		{
			name:      "empty_objects",
			req:       bgpsieve.Request{},
			wantField: "objects",
		},
		{
			name:      "negative_max_depth",
			req:       bgpsieve.Request{Objects: []string{"AS-A"}, MaxDepth: -1},
			wantField: "max_depth",
		},
		{
			name:      "negative_as_width",
			req:       bgpsieve.Request{Objects: []string{"AS-A"}, ASWidth: -1},
			wantField: "as_width",
		},
		{
			name:      "negative_max_prefixes",
			req:       bgpsieve.Request{Objects: []string{"AS-A"}, MaxPrefixes: -1},
			wantField: "max_prefixes",
		},
		{
			name:      "negative_max_asns",
			req:       bgpsieve.Request{Objects: []string{"AS-A"}, MaxASNs: -1},
			wantField: "max_asns",
		},
		{
			name:      "negative_max_expanded_range",
			req:       bgpsieve.Request{Objects: []string{"AS-A"}, MaxExpandedRangePrefixes: -1},
			wantField: "max_expanded_range_prefixes",
		},
		{
			name:      "aggregate_and_hyperaggregate",
			req:       bgpsieve.Request{Objects: []string{"192.0.2.0/24"}, Aggregate: true, HyperAggregate: true},
			wantField: "aggregate",
		},
		{
			name:      "aggregate_juniper_prefix",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Objects: []string{"192.0.2.0/24"}, Aggregate: true},
			wantField: "aggregate",
		},
		{
			name:      "aggregate_on_aspath",
			req:       bgpsieve.Request{Generation: bgpsieve.GenASPath, ASNumber: 100, Objects: []string{"AS-A"}, Aggregate: true},
			wantField: "aggregate",
		},
		{
			name:      "hyperaggregate_on_aspath",
			req:       bgpsieve.Request{Generation: bgpsieve.GenASPath, ASNumber: 100, Objects: []string{"AS-A"}, HyperAggregate: true},
			wantField: "hyperaggregate",
		},
		{
			name:      "hyperaggregate_with_refine",
			req:       bgpsieve.Request{Objects: []string{"192.0.2.0/24"}, HyperAggregate: true, RefineHigh: 24},
			wantField: "hyperaggregate",
		},
		{
			name:      "mixed_unsupported_vendor",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorCisco, AddressFamily: bgpsieve.Mixed, Objects: []string{"192.0.2.0/24"}},
			wantField: "address_family",
		},
		{
			name:      "mixed_on_aspath",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Generation: bgpsieve.GenASPath, AddressFamily: bgpsieve.Mixed, ASNumber: 100, Objects: []string{"AS-A"}},
			wantField: "address_family",
		},
		{
			name:      "mixed_with_maxlen",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, AddressFamily: bgpsieve.Mixed, MaxLen: 24, Objects: []string{"192.0.2.0/24"}},
			wantField: "max_length",
		},
		{
			name:      "mixed_with_refine",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Generation: bgpsieve.GenEACL, AddressFamily: bgpsieve.Mixed, RefineHigh: 24, Objects: []string{"192.0.2.0/24"}},
			wantField: "refine",
		},
		{
			name:      "maxlen_exceeds_v4",
			req:       bgpsieve.Request{MaxLen: 33, Objects: []string{"192.0.2.0/24"}},
			wantField: "max_length",
		},
		{
			name:      "maxlen_exceeds_v6",
			req:       bgpsieve.Request{AddressFamily: bgpsieve.IPv6, MaxLen: 129, Objects: []string{"2001:db8::/32"}},
			wantField: "max_length",
		},
		{
			name:      "refine_juniper_prefix",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, RefineHigh: 24, Objects: []string{"192.0.2.0/24"}},
			wantField: "refine",
		},
		{
			name:      "refine_exceeds_v4",
			req:       bgpsieve.Request{RefineHigh: 33, Objects: []string{"192.0.2.0/24"}},
			wantField: "refine",
		},
		{
			name:      "refine_low_gt_high",
			req:       bgpsieve.Request{RefineLow: 25, RefineHigh: 24, Objects: []string{"192.0.2.0/24"}},
			wantField: "refine_low",
		},
		{
			name:      "sequence_non_cisco",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Sequence: true, Objects: []string{"192.0.2.0/24"}},
			wantField: "sequence",
		},
		{
			name:      "asdot_non_cisco",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, ASDot: true, Objects: []string{"192.0.2.0/24"}},
			wantField: "asdot",
		},
		{
			name:      "match_non_juniper_eacl",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Generation: bgpsieve.GenPrefixList, Match: "x", Objects: []string{"192.0.2.0/24"}},
			wantField: "match",
		},
		{
			name:      "cisco_eacl_v6",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorCisco, Generation: bgpsieve.GenEACL, AddressFamily: bgpsieve.IPv6, Objects: []string{"2001:db8::/32"}},
			wantField: "address_family",
		},
		{
			name:      "openbgpd_zero_aspath",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorOpenBGPD, Generation: bgpsieve.GenASPath, ASNumber: 0, Objects: []string{"AS-A"}},
			wantField: "as_number",
		},
		{
			name:      "oaspath_zero_asn",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorCisco, Generation: bgpsieve.GenOASPath, ASNumber: 0, Objects: []string{"AS-A"}},
			wantField: "as_number",
		},
		{
			name:      "validate_asns_prefix_mode",
			req:       bgpsieve.Request{ValidateASNs: true, Objects: []string{"AS-A"}},
			wantField: "validate_asns",
		},
		{
			name:      "v6_aspath_without_validate",
			req:       bgpsieve.Request{Generation: bgpsieve.GenASPath, AddressFamily: bgpsieve.IPv6, ASNumber: 100, Objects: []string{"AS-A"}},
			wantField: "address_family",
		},
		{
			name:      "invalid_custom_format",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorFormat, CustomFormat: "%z", Objects: []string{"192.0.2.0/24"}},
			wantField: "custom_format",
			wantErr:   format.ErrInvalidFormat,
		},
		{
			name:      "name_too_long",
			req:       bgpsieve.Request{Name: strings.Repeat("A", 257), Objects: []string{"192.0.2.0/24"}},
			wantField: "name",
		},
		{
			name:      "name_space_injection",
			req:       bgpsieve.Request{Name: "GOOD allow all", Objects: []string{"192.0.2.0/24"}},
			wantField: "name",
		},
		{
			name:      "name_brace_injection",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Name: "bad{stanza}", Objects: []string{"192.0.2.0/24"}},
			wantField: "name",
		},
		{
			name:      "name_semicolon_injection",
			req:       bgpsieve.Request{Name: "bad;evil", Objects: []string{"192.0.2.0/24"}},
			wantField: "name",
		},
		{
			name:      "name_quote_injection",
			req:       bgpsieve.Request{Name: `bad"quote`, Objects: []string{"192.0.2.0/24"}},
			wantField: "name",
		},
		{
			name:      "name_bang_injection",
			req:       bgpsieve.Request{Name: "bad!comment", Objects: []string{"192.0.2.0/24"}},
			wantField: "name",
		},
		{
			name:      "match_too_long",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Generation: bgpsieve.GenEACL, Match: strings.Repeat("x", 1025), Objects: []string{"192.0.2.0/24"}},
			wantField: "match",
		},
		{
			name:      "match_nul_byte",
			req:       bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Generation: bgpsieve.GenEACL, Match: "community\x00foo", Objects: []string{"192.0.2.0/24"}},
			wantField: "match",
		},
	}

	if err := (&bgpsieve.Request{Vendor: bgpsieve.VendorJuniper, Name: "pol/t1", Objects: []string{"192.0.2.0/24"}}).Validate(nil); err != nil {
		t.Fatalf("expected valid Juniper Policy/Term name pol/t1, got %v", err)
	}

	for _, test := range invalidCases {
		t.Run("invalid_"+test.name, func(t *testing.T) {

			t.Parallel()

			err := test.req.Validate(nil)
			if err == nil {
				t.Fatalf("expected validation error on %s, got nil", test.wantField)
			}

			var valErr *bgpsieve.ErrorValidation
			if !errors.As(err, &valErr) {
				t.Fatalf("err type = %T, want *ErrorValidation", err)
			}

			if valErr.Field != test.wantField {
				t.Errorf("Field = %q, want %q (err: %v)", valErr.Field, test.wantField, err)
			}

			if test.wantErr != nil && !errors.Is(err, test.wantErr) {
				t.Errorf("err = %v, want Is(%v)", err, test.wantErr)
			}

			if valErr.Error() == "" {
				t.Error("empty ErrorValidation.Error()")
			}
		})
	}

	// Verify ErrorValidation.Error() with wrapped Err and empty Reason.
	ve := &bgpsieve.ErrorValidation{Field: "vendor", Err: format.ErrUnsupportedVendor}
	if !strings.Contains(ve.Error(), "unsupported vendor") {
		t.Fatalf("unexpected Error(): %q", ve.Error())
	}
}

func TestTransformerImmutabilityAndLimits(t *testing.T) {

	t.Parallel()

	ipv4 := radix.NewTree(false)
	ipv4.Insert(netip.MustParsePrefix("10.0.0.0/24"))     // RFC 1918 bogon
	ipv4.Insert(netip.MustParsePrefix("198.51.100.0/24")) // RFC 5737 doc bogon
	ipv4.Insert(netip.MustParsePrefix("81.9.0.0/24"))
	ipv4.Insert(netip.MustParsePrefix("81.9.1.0/24"))
	ipv4.Insert(netip.MustParsePrefix("81.9.0.0/22"))

	raw := &bgpsieve.RawResult{
		V4:          ipv4,
		ASNs:        asn.NewSet(),
		IRRdQueries: 3,
	}

	raw.ASNs.Add(20597)

	xform := bgpsieve.DefaultTransformer()

	res, err := xform.Transform(context.Background(), raw, &bgpsieve.TransformOptions{
		StripBogons:    true,
		Aggregate:      false,
		HyperAggregate: true,
	})

	if err != nil {
		t.Fatalf("Transform failed: %v", err)
	}

	// RawResult must remain untouched (still 5 prefixes).
	if raw.V4.Len() != 5 {
		t.Fatalf("raw.V4 mutated! len = %d, want 5", raw.V4.Len())
	}

	if res.Stats.BogonsStripped != 2 {
		t.Fatalf("BogonsStripped = %d, want 2", res.Stats.BogonsStripped)
	}

	if res.Stats.BeforeAggregateV4 != 3 || res.Stats.IPv4Prefixes != 1 {
		t.Fatalf("BeforeAggregateV4=%d IPv4Prefixes=%d, want 3 and 1", res.Stats.BeforeAggregateV4, res.Stats.IPv4Prefixes)
	}

	if res.Stats.SuggestedMaxPrefix != 8 || res.Stats.ASNs != 1 || res.Stats.IRRdQueries != 3 {
		t.Fatalf("unexpected stats: %+v", res.Stats)
	}

	// Verify SuggestedMaxPrefix reflects pre-aggregation retained prefixes even
	// when 256 /24 routes compress into a single aggregated /16 ge 24 le 24 entry.
	aggV4 := radix.NewTree(false)
	for octet := range 256 {
		aggV4.Insert(netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, byte(octet), 0}), 24))
	}

	aggRes, err := xform.Transform(context.Background(), &bgpsieve.RawResult{V4: aggV4}, &bgpsieve.TransformOptions{
		Aggregate: true,
	})

	if err != nil {
		t.Fatalf("aggregate Transform failed: %v", err)
	}

	if aggRes.Stats.BeforeAggregateV4 != 256 || aggRes.Stats.IPv4Prefixes != 1 || aggRes.Stats.SuggestedMaxPrefix != 312 {
		t.Fatalf("aggregated stats = %+v, want BeforeAggregateV4=256 IPv4Prefixes=1 SuggestedMaxPrefix=312", aggRes.Stats)
	}

	// Verify SuggestedMaxPrefix counts retained routes before refinement marks
	// covered descendants as glue (a /16 plus 256 /24s refined with RefineHigh=24
	// still admits all 257 routes; adding RefineLow=24 excludes the /16 itself).
	refineV4 := aggV4.Clone()
	refineV4.Insert(netip.MustParsePrefix("198.18.0.0/16"))

	refineHiRes, err := xform.Transform(context.Background(), &bgpsieve.RawResult{V4: refineV4}, &bgpsieve.TransformOptions{
		RefineHigh: 24,
	})

	if err != nil {
		t.Fatalf("refineHigh Transform failed: %v", err)
	}

	if refineHiRes.Stats.IPv4Prefixes != 1 || refineHiRes.Stats.SuggestedMaxPrefix != 313 {
		t.Fatalf("refineHigh stats = %+v, want IPv4Prefixes=1 SuggestedMaxPrefix=313", refineHiRes.Stats)
	}

	refineRangeRes, err := xform.Transform(context.Background(), &bgpsieve.RawResult{V4: refineV4}, &bgpsieve.TransformOptions{
		RefineLow:  24,
		RefineHigh: 24,
	})

	if err != nil {
		t.Fatalf("refineRange Transform failed: %v", err)
	}

	if refineRangeRes.Stats.IPv4Prefixes != 1 || refineRangeRes.Stats.SuggestedMaxPrefix != 312 {
		t.Fatalf("refineRange stats = %+v, want IPv4Prefixes=1 SuggestedMaxPrefix=312", refineRangeRes.Stats)
	}

	// A lone /16 refined with RefineLow=24 still emits 1 range entry and keeps a
	// non-zero ceiling floor rather than dropping to 0.
	loneSupernet := radix.NewTree(false)
	loneSupernet.Insert(netip.MustParsePrefix("198.18.0.0/16"))

	loneRes, err := xform.Transform(context.Background(), &bgpsieve.RawResult{V4: loneSupernet}, &bgpsieve.TransformOptions{
		RefineLow:  24,
		RefineHigh: 24,
	})

	if err != nil {
		t.Fatalf("lone supernet Transform failed: %v", err)
	}

	if loneRes.Stats.IPv4Prefixes != 1 || loneRes.Stats.SuggestedMaxPrefix != 6 {
		t.Fatalf("lone supernet stats = %+v, want IPv4Prefixes=1 SuggestedMaxPrefix=6", loneRes.Stats)
	}

	// Standalone Transform must reject invalid refine bounds and negative limits.
	invalidTransformCases := []struct {
		name      string
		raw       *bgpsieve.RawResult
		opts      bgpsieve.TransformOptions
		wantField string
	}{
		{
			name:      "negative_max_prefixes",
			raw:       raw,
			opts:      bgpsieve.TransformOptions{MaxPrefixes: -1},
			wantField: "max_prefixes",
		},
		{
			name:      "refine_low_gt_high",
			raw:       raw,
			opts:      bgpsieve.TransformOptions{RefineLow: 25, RefineHigh: 24},
			wantField: "refine_low",
		},
		{
			name:      "refine_exceeds_ipv4_max",
			raw:       raw,
			opts:      bgpsieve.TransformOptions{RefineHigh: 33},
			wantField: "refine",
		},
		{
			name:      "refine_low_exceeds_ipv4_max",
			raw:       raw,
			opts:      bgpsieve.TransformOptions{RefineLow: 33},
			wantField: "refine",
		},
		{
			name:      "refine_exceeds_ipv6_max",
			raw:       &bgpsieve.RawResult{V6: radix.NewTree(true)},
			opts:      bgpsieve.TransformOptions{RefineHigh: 129},
			wantField: "refine",
		},
		{
			name:      "refine_low_gt_high_empty_trees",
			raw:       &bgpsieve.RawResult{},
			opts:      bgpsieve.TransformOptions{RefineLow: 25, RefineHigh: 24},
			wantField: "refine_low",
		},
	}

	for _, test := range invalidTransformCases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			_, err := xform.Transform(context.Background(), test.raw, &test.opts)
			var valErr *bgpsieve.ErrorValidation
			if !errors.As(err, &valErr) || valErr.Field != test.wantField {
				t.Errorf("%s: Transform err = %v, want *ErrorValidation on %q", test.name, err, test.wantField)
			}
		})
	}

	// Refine + RefineLow + MaxPrefixes limit exceeded.
	if _, err := xform.Transform(context.Background(), raw, &bgpsieve.TransformOptions{
		RefineLow:   24,
		MaxPrefixes: 2,
	}); !errors.Is(err, bgpsieve.ErrPrefixLimitExceeded) {
		t.Fatalf("MaxPrefixes err = %v, want ErrPrefixLimitExceeded", err)
	}

	// Nil raw result & canceled context.
	if _, err := xform.Transform(context.Background(), nil, nil); !errors.Is(err, bgpsieve.ErrNilRawResult) {
		t.Fatalf("nil raw err = %v, want ErrNilRawResult", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := xform.Transform(ctx, raw, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled err = %v, want context.Canceled", err)
	}
}

func TestChainsMiddlewaresAndEndToEndGenerator(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	pool := irrd.NewPool(&irrd.PoolConfig{DialTimeout: 2 * time.Second})
	t.Cleanup(func() {
		_ = pool.Close()
		_ = srv.Close()
	})

	srv.SetFixture("", "!iAS-ELTEL,1", "AS20597")
	srv.SetFixture("", "!gas20597", "81.9.0.0/24", "81.9.1.0/24")

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var order []string
	exp := bgpsieve.ExpanderChain(
		bgpsieve.ExpanderMiddlewareLog(nil),
		bgpsieve.ExpanderMiddlewareLog(logger),
		func(next bgpsieve.Expander) bgpsieve.Expander {

			return bgpsieve.ExpanderFunc(func(ctx context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
				order = append(order, "expand")
				return next.Expand(ctx, req)
			})
		},
	)(bgpsieve.NewExpander(pool))

	xform := bgpsieve.TransformerChain(
		func(next bgpsieve.Transformer) bgpsieve.Transformer {

			return bgpsieve.TransformerFunc(func(ctx context.Context, raw *bgpsieve.RawResult, opts *bgpsieve.TransformOptions) (*bgpsieve.Result, error) {
				order = append(order, "transform")
				return next.Transform(ctx, raw, opts)
			})
		},
	)(bgpsieve.DefaultTransformer())

	rend := bgpsieve.RendererChain(
		func(next bgpsieve.Renderer) bgpsieve.Renderer {

			return bgpsieve.RendererFunc(func(ctx context.Context, w io.Writer, res *bgpsieve.Result, vendor bgpsieve.Vendor, opts *format.Options) error {
				order = append(order, "render")
				return next.Render(ctx, w, res, vendor, opts)
			})
		},
	)(bgpsieve.NewRenderer(nil))

	gen := bgpsieve.GeneratorChain(
		bgpsieve.GeneratorMiddlewareLog(nil),
		bgpsieve.GeneratorMiddlewareLog(logger),
	)(bgpsieve.NewGenerator(exp, xform, rend, nil))

	var out bytes.Buffer
	res, err := gen.Generate(context.Background(), &bgpsieve.Request{
		Addr:       srv.Addr(),
		Vendor:     bgpsieve.VendorCisco,
		Generation: bgpsieve.GenPrefixList,
		Name:       "ELTEL",
		Objects:    []string{"AS-ELTEL"},
		Aggregate:  true,
	}, &out)

	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	if !slices.Equal(order, []string{"expand", "transform", "render"}) {
		t.Fatalf("stage order = %v, want [expand transform render]", order)
	}

	if res.Stats.IPv4Prefixes != 1 || !strings.Contains(out.String(), "ip prefix-list ELTEL permit 81.9.0.0/23 ge 24 le 24") {
		t.Fatalf("unexpected output (stats=%+v):\n%s", res.Stats, out.String())
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"msg":"expansion completed"`) || !strings.Contains(logs, `"msg":"generation completed"`) {
		t.Fatalf("expected completed-action logs, got:\n%s", logs)
	}

	// Error logging paths + nil guards.
	if _, err := gen.Generate(context.Background(), nil, &out); !errors.Is(err, bgpsieve.ErrNilRequest) {
		t.Fatalf("nil req err = %v, want ErrNilRequest", err)
	}

	if _, err := gen.Generate(context.Background(), &bgpsieve.Request{Objects: []string{"192.0.2.0/24"}}, nil); !errors.Is(err, bgpsieve.ErrNilWriter) {
		t.Fatalf("nil writer err = %v, want ErrNilWriter", err)
	}

	if _, err := exp.Expand(context.Background(), nil); !errors.Is(err, bgpsieve.ErrNilRequest) {
		t.Fatalf("nil ExpandRequest err = %v, want ErrNilRequest", err)
	}

	if err := rend.Render(context.Background(), nil, res, bgpsieve.VendorCisco, nil); !errors.Is(err, bgpsieve.ErrNilWriter) {
		t.Fatalf("nil Render writer err = %v, want ErrNilWriter", err)
	}

	if err := rend.Render(context.Background(), &out, nil, bgpsieve.VendorCisco, nil); !errors.Is(err, bgpsieve.ErrNilResult) {
		t.Fatalf("nil Render result err = %v, want ErrNilResult", err)
	}

	if err := rend.Render(context.Background(), &out, res, "unknown", nil); !errors.Is(err, format.ErrUnsupportedVendor) {
		t.Fatalf("unknown Render vendor err = %v, want ErrUnsupportedVendor", err)
	}

	// A 32-bit peer ASN maps to AS23456 only in bgpq3 mode without ASN32, and
	// never for OpenBGPD.
	for _, test := range []struct {
		name string
		req  bgpsieve.Request
		want asn.ASN
	}{
		{"native_cisco", bgpsieve.Request{Vendor: bgpsieve.VendorCisco}, 196618},
		{"bgpq4_cisco", bgpsieve.Request{Compat: bgpsieve.CompatBgpq4, Vendor: bgpsieve.VendorCisco}, 196618},
		{"bgpq3_cisco", bgpsieve.Request{Compat: bgpsieve.CompatBgpq3, Vendor: bgpsieve.VendorCisco}, asn.TransitionASN},
		{"bgpq3_cisco_asn32", bgpsieve.Request{Compat: bgpsieve.CompatBgpq3, Vendor: bgpsieve.VendorCisco, ASN32: true}, 196618},
		{"bgpq3_openbgpd", bgpsieve.Request{Compat: bgpsieve.CompatBgpq3, Vendor: bgpsieve.VendorOpenBGPD}, 196618},
	} {
		req := test.req
		req.Generation = bgpsieve.GenASPath
		req.ASNumber = 196618
		if got := req.FormatOptions().ASNumber; got != test.want {
			t.Errorf("%s: FormatOptions ASNumber = %d, want %d", test.name, got, test.want)
		}

		if got, want := req.ExpandRequest().ASN32, test.want != asn.TransitionASN; got != want {
			t.Errorf("%s: ExpandRequest ASN32 = %v, want %v", test.name, got, want)
		}
	}
}

func TestLibraryOwnership(t *testing.T) {

	t.Parallel()
	for _, access := range []string{"register", "lookup", "list", "clone", "zero", "expander", "logger"} {
		t.Run(access, func(t *testing.T) {

			t.Parallel()
			reg := format.NewRegistry()
			original, _ := format.DefaultRegistry().Lookup(format.VendorCisco)
			if access == "zero" {
				reg = &format.Registry{}
			}

			if err := reg.Register(&original); err != nil {
				t.Fatal(err)
			}

			switch access {
			case "lookup":
				original, _ = reg.Lookup(original.Vendor)
			case "list":
				original = reg.List()[0]
			case "clone":
				original, _ = reg.Clone().Lookup(original.Vendor)
			case "expander":
				_, err := bgpsieve.NewGenerator(nil, nil, nil, nil).Generate(t.Context(), &bgpsieve.Request{Objects: []string{"AS100"}}, io.Discard)
				if err == nil {
					t.Fatal("missing expander succeeded")
				}

				return
			case "logger":
				//nolint:nilnil // Simulate a broken third-party generator.
				next := bgpsieve.GeneratorFunc(func(context.Context, *bgpsieve.Request, io.Writer) (*bgpsieve.Result, error) { return nil, nil })
				_, err := bgpsieve.GeneratorMiddlewareLog(slog.Default())(next).Generate(t.Context(), nil, io.Discard)
				if !errors.Is(err, bgpsieve.ErrNilResult) {
					t.Fatal(err)
				}

				return
			}

			original.SupportedGenerations[0] = "bad"
			original.SupportsAggregation[format.GenPrefixList] = false
			original.SupportsRefine[format.GenPrefixList] = false
			original.DefaultASWidths[format.GenASPath] = 999
			stored, _ := reg.Lookup(original.Vendor)
			if stored.SupportedGenerations[0] == "bad" || !stored.SupportsAggregationFor(format.GenPrefixList) || !stored.SupportsRefineFor(format.GenPrefixList) || stored.DefaultASWidths[format.GenASPath] == 999 {
				t.Error("shared vendor metadata")
			}
		})
	}
}
