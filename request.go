package bgpsieve

import (
	"fmt"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/radix"
	"github.com/jonreyna/bgpsieve/rpki"
)

const (
	fieldAddressFamily   = "address_family"
	fieldASNumber        = "as_number"
	fieldMaxPrefixes     = "max_prefixes"
	fieldHyperAggregate  = "hyperaggregate"
	fieldRefine          = "refine"
	fieldRefineLow       = "refine_low"
	fieldRPKIDropInvalid = "rpki_drop_invalid"
	reasonNonNegative    = "must be >= 0"
	ipv4MaxPrefixBits    = 32
	ipv6MaxPrefixBits    = 128
)

// Request specifies an end-to-end BGP routing policy generation request.
// Zero values select bgpq3 defaults (Cisco IOS, prefix-list, IPv4, name "NN").
type Request struct {
	// Compat selects the compatibility personality (empty or [CompatNative],
	// [CompatBgpq3], or [CompatBgpq4]).
	Compat Compat
	// Backend is the logical IRRd backend name for politeness isolation and telemetry.
	Backend string
	// Addr is the target IRRd server address ("host", "host:port", or "[::1]:port").
	Addr string
	// Sources is the ordered list of IRR database sources (-S / IRRD_SOURCES).
	Sources []string
	// Vendor selects the target router or output syntax (defaults to [VendorCisco]).
	Vendor Vendor
	// Generation selects the policy construct (defaults to [GenPrefixList]).
	Generation Generation
	// AddressFamily selects IPv4, IPv6, or Mixed (defaults to [IPv4]).
	AddressFamily AddressFamily
	// Name is the generated policy/list name (defaults to [format.DefaultName], "NN").
	Name string
	// Objects lists the IRR objects to expand (AS-SETs, ROUTE-SETs, SOURCE::OBJECT,
	// ASNs, CIDR prefixes, or RPSL prefix ranges).
	Objects []string
	// Stoplist lists case-insensitive AS-SETs or ASNs to skip (EXCEPT).
	Stoplist []string
	// ASNumber is the peer ASN for [GenASPath] (-f) or [GenOASPath] (-G), or the
	// replacement/deny ASN for empty OpenBGPD prefix-lists and Juniper as-lists (-a).
	ASNumber asn.ASN
	// ASWidth sets the maximum ASNs per output line (-W).
	ASWidth int
	// ASWidthSet distinguishes explicit ASWidth == 0 (unlimited, -W 0) from unset.
	ASWidthSet bool
	// ASDot formats 32-bit ASNs in Cisco RFC 5396 asdot notation (-D).
	ASDot bool
	// Sequence emits Cisco IOS prefix-list sequence numbers (-s).
	Sequence bool
	// Match supplies extra match conditions for Juniper route-filters (-M).
	Match string
	// AllowMatchDelimiters lets Match hold newlines, carriage returns, braces,
	// semicolons, and comment starts (see [format.Options.AllowMatchDelimiters]). The CLI sets
	// it, since its user writes their own config; the HTTP API doesn't.
	AllowMatchDelimiters bool
	// CustomFormat supplies the user-defined format string for [VendorFormat] (-F).
	CustomFormat string
	// Aggregate performs exact mathematical prefix aggregation (-A).
	Aggregate bool
	// HyperAggregate retains only top-level supernets (-H, implies Aggregate).
	HyperAggregate bool
	// StripBogons removes martian/bogon prefixes prior to refine and aggregation.
	StripBogons bool
	// RefineLow raises the minimum accepted mask length (-r).
	RefineLow uint8
	// RefineHigh sets the maximum accepted mask length for more-specifics (-R).
	RefineHigh uint8
	// MaxLen drops prefixes with mask length greater than MaxLen (-m).
	MaxLen uint8
	// MaxDepth limits client-side AS-SET recursion depth (-L). Zero is unlimited.
	MaxDepth int
	// ASN32 keeps 32-bit ASNs in [CompatBgpq3] mode, which otherwise folds
	// them into AS23456 as C bgpq3 does without -3. Native and bgpq4 modes,
	// and OpenBGPD ([VendorOpenBGPD]) output, always keep them.
	ASN32 bool
	// AllowAS23456 accepts transition AS23456 (-2).
	AllowAS23456 bool
	// AllowSpecialASNs accepts private, documentation, and reserved ASNs (-p).
	AllowSpecialASNs bool
	// ValidateASNs keeps only ASNs with registered routes (-w).
	ValidateASNs bool
	// Sequential disables IRRd pipelining (-T).
	Sequential bool
	// ParseOptions controls prefix parsing compatibility.
	ParseOptions radix.ParseOptions
	// MaxPrefixes caps the post-transform emitted prefix count. Zero disables the cap.
	MaxPrefixes int
	// MaxASNs caps the total distinct ASNs collected during expansion. Zero disables the cap.
	MaxASNs int
	// MaxExpandedRangePrefixes caps single RPSL prefix-range expansion size.
	MaxExpandedRangePrefixes int
	// EscapeJSONSlash escapes '/' as '\/' in JSON output for legacy C bgpq3 parity.
	EscapeJSONSlash bool
	// NokiaOASPathOmitCommit omits trailing "exit\ncommit\n" in Nokia SR OS
	// classic [GenOASPath] output for legacy C bgpq3 parity.
	NokiaOASPathOmitCommit bool
	// UseAQuery enables IRRd 4's !a4/!a6 fast prefix expansion when supported
	// (used by bgpq4 compatibility mode).
	UseAQuery bool
	// UseServerExclude enables IRRd 4.4's server-side !e set exclusion when
	// supported, falling back to client-side BFS on older servers.
	UseServerExclude bool
	// FailOnMissing fails generation with [ErrObjectMissing] when any requested
	// IRR object is missing or expands to zero entries.
	FailOnMissing bool
	// NoDelete omits leading vendor deletion or replace statements (such as
	// "no ip prefix-list" or Juniper "replace:").
	NoDelete bool
	// RPKITable supplies the VRP dataset used when RPKIDropInvalid is true.
	RPKITable *rpki.Table
	// RPKIDropInvalid prunes RPKI-Invalid prefixes before refinement and
	// aggregation.
	RPKIDropInvalid bool
	// UnknownOriginPolicy selects how origin-unknown prefixes are handled when
	// RPKI validation is active (default [UnknownOriginKeep]).
	UnknownOriginPolicy UnknownOriginPolicy
}

// Validate checks r against vendor capabilities in reg (defaulting to
// [format.DefaultRegistry] when reg is nil) and returns a [*ErrorValidation] on
// any mutually exclusive or unsupported option combination.
func (request *Request) Validate(reg *format.Registry) error {

	if request == nil {
		return ErrNilRequest
	}

	if reg == nil {
		reg = format.DefaultRegistry()
	}

	if !request.Compat.IsValid() {
		return &ErrorValidation{Field: "compat", Reason: fmt.Sprintf("unknown compat mode %q", request.Compat)}
	}

	if !request.UnknownOriginPolicy.IsValid() {
		return &ErrorValidation{
			Field:  "unknown_origin_policy",
			Reason: fmt.Sprintf("unknown policy %q (expected keep, drop, or lookup)", request.UnknownOriginPolicy),
		}
	}

	if request.RPKIDropInvalid {
		if err := validatePruning(
			request.RPKITable, request.HyperAggregate, request.RefineLow > 0 || request.RefineHigh > 0,
		); err != nil {
			return err
		}
	}

	vendor := request.effectiveVendor()
	gen := request.effectiveGeneration()
	if request.RPKIDropInvalid && !gen.IsPrefixMode() {
		return &ErrorValidation{
			Field:  fieldRPKIDropInvalid,
			Reason: fmt.Sprintf("RPKI pruning applies to prefixes, and %s output has none", gen),
		}
	}

	family, err := request.effectiveAF()
	if err != nil {
		return err
	}

	spec, ok := reg.Lookup(vendor)
	if !ok {
		return &ErrorValidation{
			Field:  "vendor",
			Reason: fmt.Sprintf("unknown vendor %q", vendor),
			Err:    format.ErrUnsupportedVendor,
		}
	}

	if !spec.SupportsGeneration(gen) {
		return &ErrorValidation{
			Field:  "generation",
			Reason: fmt.Sprintf("%s does not support %s", vendor, gen),
			Err:    format.ErrUnsupportedGeneration,
		}
	}

	if len(request.Objects) == 0 {
		return &ErrorValidation{Field: "objects", Reason: "at least one IRR object or prefix is required"}
	}

	if err := request.validateBounds(); err != nil {
		return err
	}

	if err := request.validatePrefixOptions(&spec, vendor, gen, family); err != nil {
		return err
	}

	return request.validateVendorOptions(&spec, vendor, gen, family)
}

// ExpandRequest converts r into the vendor-agnostic [ExpandRequest] consumed by
// [Expander.Expand].
func (request *Request) ExpandRequest() *ExpandRequest {

	gen := request.effectiveGeneration()
	family := request.AddressFamily
	if family == "" {
		family = IPv4
	}

	return &ExpandRequest{TrackRoots: request.FailOnMissing,
		Backend:                  request.Backend,
		Addr:                     request.Addr,
		Sources:                  request.Sources,
		Objects:                  request.Objects,
		Stoplist:                 request.Stoplist,
		AddressFamily:            family,
		ExpandPrefixes:           gen.IsPrefixMode(),
		ValidateASNs:             request.ValidateASNs,
		ASN32:                    request.asn32(),
		AllowAS23456:             request.AllowAS23456,
		AllowSpecialASNs:         request.AllowSpecialASNs,
		MaxLen:                   request.MaxLen,
		MaxDepth:                 request.MaxDepth,
		Sequential:               request.Sequential,
		ParseOptions:             request.ParseOptions,
		MaxExpandedRangePrefixes: request.MaxExpandedRangePrefixes,
		MaxASNs:                  request.MaxASNs,
		UseAQuery:                request.UseAQuery && !request.RPKIDropInvalid && !request.FailOnMissing,
		UseServerExclude:         request.UseServerExclude,
		RequireOrigins:           request.RPKIDropInvalid,
		ResolveUnknownOrigins:    request.RPKIDropInvalid && request.UnknownOriginPolicy == UnknownOriginLookup,
	}
}

// TransformOptions extracts the post-expansion [TransformOptions] for
// [Transformer.Transform].
func (request *Request) TransformOptions() *TransformOptions {

	return &TransformOptions{Compat: request.Compat,
		StripBogons:         request.StripBogons,
		RPKITable:           request.RPKITable,
		RPKIDropInvalid:     request.RPKIDropInvalid,
		UnknownOriginPolicy: request.UnknownOriginPolicy,
		RefineLow:           request.RefineLow,
		RefineHigh:          request.RefineHigh,
		Aggregate:           request.Aggregate,
		HyperAggregate:      request.HyperAggregate,
		MaxPrefixes:         request.MaxPrefixes,
	}
}

// FormatOptions converts r into [format.Options] for [Renderer.Render].
func (request *Request) FormatOptions() *format.Options {

	gen := request.effectiveGeneration()
	family := request.AddressFamily
	if family == "" {
		family = IPv4
	}

	asNum := request.ASNumber
	if !request.asn32() && asNum.Is32Bit() {
		asNum = asn.TransitionASN
	}

	return &format.Options{
		Generation:             gen,
		Name:                   request.Name,
		IPv6:                   family == IPv6,
		MixedAF:                family == Mixed,
		ASNumber:               asNum,
		ASWidth:                request.ASWidth,
		ASWidthSet:             request.ASWidthSet,
		ASDot:                  request.ASDot,
		Sequence:               request.Sequence,
		Match:                  request.Match,
		AllowMatchDelimiters:   request.AllowMatchDelimiters,
		CustomFormat:           request.CustomFormat,
		EscapeJSONSlash:        request.EscapeJSONSlash,
		NokiaOASPathOmitCommit: request.NokiaOASPathOmitCommit,
		NoDelete:               request.NoDelete,
		Bgpq4Format:            request.Compat == CompatBgpq4,
		Bgpq3Format:            request.Compat == CompatBgpq3,
	}
}

func (request *Request) validateBounds() error {

	if request.MaxDepth < 0 {
		return &ErrorValidation{Field: "max_depth", Reason: reasonNonNegative}
	}

	if request.ASWidth < 0 {
		return &ErrorValidation{Field: "as_width", Reason: reasonNonNegative}
	}

	if request.MaxPrefixes < 0 {
		return &ErrorValidation{Field: fieldMaxPrefixes, Reason: reasonNonNegative}
	}

	if request.MaxASNs < 0 {
		return &ErrorValidation{Field: "max_asns", Reason: reasonNonNegative}
	}

	if request.MaxExpandedRangePrefixes < 0 {
		return &ErrorValidation{Field: "max_expanded_range_prefixes", Reason: reasonNonNegative}
	}

	if err := format.ValidateName(request.Name); err != nil {
		return &ErrorValidation{Field: "name", Err: err}
	}

	if err := format.ValidateMatch(request.Match, request.AllowMatchDelimiters); err != nil {
		return &ErrorValidation{Field: "match", Err: err}
	}

	return nil
}

func (request *Request) validatePrefixOptions(
	spec *format.VendorSpec,
	vendor Vendor,
	gen Generation,
	family AddressFamily,
) error {

	if request.Aggregate && request.HyperAggregate {
		return &ErrorValidation{Field: "aggregate", Reason: "aggregate (-A) and hyperaggregate (-H) are mutually exclusive"}
	}

	if request.Aggregate {
		allowFormatAgg := vendor == VendorFormat && request.Compat == CompatBgpq4 && gen == GenPrefixList
		if !gen.IsPrefixMode() || (!spec.SupportsAggregationFor(gen) && !allowFormatAgg) {
			return &ErrorValidation{
				Field:  "aggregate",
				Reason: fmt.Sprintf("aggregation (-A) is not supported for %s %s", vendor, gen),
			}
		}
	}

	if request.HyperAggregate {
		if !gen.IsPrefixMode() {
			return &ErrorValidation{
				Field:  fieldHyperAggregate,
				Reason: "hyperaggregation (-H) is supported only for prefix modes",
			}
		}

		if request.RefineLow > 0 || request.RefineHigh > 0 {
			return &ErrorValidation{
				Field:  fieldHyperAggregate,
				Reason: "hyperaggregation (-H) is incompatible with refine (-r/-R)",
			}
		}
	}

	if family == Mixed {
		if err := request.validateMixedAF(spec, vendor, gen); err != nil {
			return err
		}
	}

	return request.validateMaskBounds(spec, vendor, gen, family)
}

func (request *Request) validateMixedAF(spec *format.VendorSpec, vendor Vendor, gen Generation) error {

	if !spec.SupportsMixedAF {
		return &ErrorValidation{
			Field:  fieldAddressFamily,
			Reason: fmt.Sprintf("mixed-af (-x) is not supported for %s", vendor),
		}
	}

	if !gen.IsPrefixMode() {
		return &ErrorValidation{Field: fieldAddressFamily, Reason: "mixed-af (-x) is supported only for prefix modes"}
	}

	if request.MaxLen > 0 {
		return &ErrorValidation{Field: "max_length", Reason: "max-length (-m) cannot be used with mixed-af (-x)"}
	}

	if request.RefineLow > 0 || request.RefineHigh > 0 {
		return &ErrorValidation{Field: fieldRefine, Reason: "refine (-r/-R) cannot be used with mixed-af (-x)"}
	}

	return nil
}

func (request *Request) validateMaskBounds(
	spec *format.VendorSpec,
	vendor Vendor,
	gen Generation,
	family AddressFamily,
) error {

	maxBits := uint8(ipv4MaxPrefixBits)
	if family == IPv6 {
		maxBits = ipv6MaxPrefixBits
	}

	if request.MaxLen > maxBits {
		return &ErrorValidation{
			Field:  "max_length",
			Reason: fmt.Sprintf("value %d exceeds maximum %d for %s", request.MaxLen, maxBits, family),
		}
	}

	if request.RefineLow == 0 && request.RefineHigh == 0 {
		return nil
	}

	if !gen.IsPrefixMode() || !spec.SupportsRefineFor(gen) {
		return &ErrorValidation{
			Field:  fieldRefine,
			Reason: fmt.Sprintf("refine (-r/-R) is not supported for %s %s", vendor, gen),
		}
	}

	high := request.RefineHigh
	if high == 0 {
		high = maxBits
	}

	if request.RefineLow > maxBits || high > maxBits {
		return &ErrorValidation{
			Field:  fieldRefine,
			Reason: fmt.Sprintf("refine bounds %d..%d exceed maximum %d for %s", request.RefineLow, high, maxBits, family),
		}
	}

	if request.RefineLow > high {
		return &ErrorValidation{
			Field:  fieldRefineLow,
			Reason: fmt.Sprintf("refine_low (%d) cannot exceed refine_high (%d)", request.RefineLow, high),
		}
	}

	return nil
}

func (request *Request) validateVendorOptions(
	spec *format.VendorSpec,
	vendor Vendor,
	gen Generation,
	family AddressFamily,
) error {

	if request.Sequence && (!spec.SupportsSequence || !gen.IsPrefixMode()) {
		return &ErrorValidation{
			Field:  "sequence",
			Reason: "sequence numbers (-s) are supported only for Cisco IOS and Arista EOS prefix modes",
		}
	}

	if request.Compat == CompatBgpq4 && gen == GenASSet && vendor == VendorJuniper {
		return &ErrorValidation{
			Field:  "generation",
			Reason: "as-sets (-t) in bgpq4 mode are supported for JSON, OpenBGPD, and BIRD only",
		}
	}

	if request.ASDot && !spec.SupportsASDot {
		return &ErrorValidation{Field: "asdot", Reason: "asdot (-D) is supported only for Cisco IOS"}
	}

	if request.Match != "" && (!spec.SupportsMatch || gen != GenEACL) {
		return &ErrorValidation{
			Field:  "match",
			Reason: "extra match conditions (-M) are supported only for Juniper route-filters (-E)",
		}
	}

	if gen == GenEACL && family == IPv6 && !spec.SupportsIPv6EACL {
		return &ErrorValidation{
			Field:  fieldAddressFamily,
			Reason: fmt.Sprintf("IPv6 is not supported for %s %s", vendor, gen),
		}
	}

	if err := request.validateASNOptions(spec, vendor, gen, family); err != nil {
		return err
	}

	if vendor == VendorFormat {
		if _, err := format.CompileCustom(request.CustomFormat); err != nil {
			return &ErrorValidation{Field: "custom_format", Reason: "invalid format string", Err: err}
		}
	}

	return nil
}

func (request *Request) validateASNOptions(
	spec *format.VendorSpec,
	vendor Vendor,
	gen Generation,
	family AddressFamily,
) error {

	if gen == GenASPath && request.ASNumber == 0 && !spec.SupportsZeroASPath {
		return &ErrorValidation{Field: fieldASNumber, Reason: fmt.Sprintf("-f 0 is not supported for %s", vendor)}
	}

	if gen == GenOASPath && request.ASNumber == 0 {
		return &ErrorValidation{Field: fieldASNumber, Reason: "outbound AS-path (-G) requires an ASN >= 1"}
	}

	if gen == GenASList && request.ASNumber == 0 {
		return &ErrorValidation{Field: fieldASNumber, Reason: "origin AS-list (-H) requires an ASN >= 1"}
	}

	if request.ValidateASNs && !gen.IsASNMode() {
		return &ErrorValidation{
			Field:  "validate_asns",
			Reason: "ASN validation (-w) is valid only for AS-path or AS-set modes",
		}
	}

	if (gen == GenASPath || gen == GenOASPath || gen == GenASList) && family == IPv6 && !request.ValidateASNs {
		return &ErrorValidation{
			Field:  fieldAddressFamily,
			Reason: "IPv6 (-6) with AS-path generation requires ASN validation (-w)",
		}
	}

	return nil
}

// asn32 reports whether 32-bit ASNs pass through unchanged. Only bgpq3 mode
// folds them into AS23456, and only without -3, as C bgpq3 does.
func (request *Request) asn32() bool {
	return request.ASN32 || request.Compat != CompatBgpq3 || request.effectiveVendor() == VendorOpenBGPD
}

func (request *Request) effectiveVendor() Vendor {

	if request.Vendor == "" {
		return VendorCisco
	}

	return request.Vendor
}

func (request *Request) effectiveGeneration() Generation {

	if request.Generation == "" {
		return GenPrefixList
	}

	return request.Generation
}

func (request *Request) effectiveAF() (AddressFamily, error) {

	if request.AddressFamily == "" {
		return IPv4, nil
	}

	switch request.AddressFamily {
	case IPv4, IPv6, Mixed:
		return request.AddressFamily, nil

	default:
		return "", &ErrorValidation{
			Field:  "address_family",
			Reason: fmt.Sprintf("unknown address family %q", request.AddressFamily),
		}
	}
}
