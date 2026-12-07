package bgpsieve

import (
	"fmt"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/radix"
	"github.com/jonreyna/bgpsieve/rpki"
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
	// ASN32 indicates the target router supports 32-bit ASNs (-3).
	// OpenBGPD ([VendorOpenBGPD]) enables ASN32 automatically.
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
// [format.DefaultRegistry] when reg is nil) and returns a [*ValidationError] on
// any mutually exclusive or unsupported option combination.
func (r *Request) Validate(reg *format.Registry) error {

	if r == nil {
		return ErrNilRequest
	}

	if reg == nil {
		reg = format.DefaultRegistry()
	}

	if !r.Compat.IsValid() {
		return &ValidationError{Field: "compat", Reason: fmt.Sprintf("unknown compat mode %q", r.Compat)}
	}

	if !r.UnknownOriginPolicy.IsValid() {
		return &ValidationError{Field: "unknown_origin_policy", Reason: fmt.Sprintf("unknown policy %q (expected keep, drop, or lookup)", r.UnknownOriginPolicy)}
	}

	if r.RPKIDropInvalid && r.RPKITable == nil {
		return &ValidationError{Field: "rpki_drop_invalid", Reason: "RPKI pruning requires a loaded VRP table"}
	}

	vendor := r.effectiveVendor()
	gen := r.effectiveGeneration()
	if r.RPKIDropInvalid && !gen.IsPrefixMode() {
		return &ValidationError{Field: "rpki_drop_invalid", Reason: fmt.Sprintf("RPKI pruning applies to prefixes, and %s output has none", gen)}
	}

	af, err := r.effectiveAF()
	if err != nil {
		return err
	}

	spec, ok := reg.Lookup(vendor)
	if !ok {
		return &ValidationError{
			Field:  "vendor",
			Reason: fmt.Sprintf("unknown vendor %q", vendor),
			Err:    format.ErrUnsupportedVendor,
		}
	}

	if !spec.SupportsGeneration(gen) {
		return &ValidationError{
			Field:  "generation",
			Reason: fmt.Sprintf("%s does not support %s", vendor, gen),
			Err:    format.ErrUnsupportedGeneration,
		}
	}

	if len(r.Objects) == 0 {
		return &ValidationError{Field: "objects", Reason: "at least one IRR object or prefix is required"}
	}

	if err := r.validateBounds(); err != nil {
		return err
	}

	if err := r.validatePrefixOptions(&spec, vendor, gen, af); err != nil {
		return err
	}

	return r.validateVendorOptions(&spec, vendor, gen, af)
}

func (r *Request) validateBounds() error {

	if r.MaxDepth < 0 {
		return &ValidationError{Field: "max_depth", Reason: "must be >= 0"}
	}

	if r.ASWidth < 0 {
		return &ValidationError{Field: "as_width", Reason: "must be >= 0"}
	}

	if r.MaxPrefixes < 0 {
		return &ValidationError{Field: "max_prefixes", Reason: "must be >= 0"}
	}

	if r.MaxASNs < 0 {
		return &ValidationError{Field: "max_asns", Reason: "must be >= 0"}
	}

	if r.MaxExpandedRangePrefixes < 0 {
		return &ValidationError{Field: "max_expanded_range_prefixes", Reason: "must be >= 0"}
	}

	if err := validateRequestName(r.Name); err != nil {
		return err
	}

	if err := validateRequestMatch(r.Match); err != nil {
		return err
	}

	return nil
}

const (
	maxRequestNameLen  = 256
	maxRequestMatchLen = 1024
)

func validateRequestName(name string) error {

	if name == "" {
		return nil
	}

	if len(name) > maxRequestNameLen {
		return &ValidationError{
			Field:  "name",
			Reason: fmt.Sprintf("exceeds maximum length of %d bytes", maxRequestNameLen),
		}
	}

	for i := range len(name) {
		b := name[i]
		isAlpha := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
		isDigit := b >= '0' && b <= '9'
		isAllowedPunct := b == '.' || b == '_' || b == ':' || b == '/' || b == '-'
		if !isAlpha && !isDigit && !isAllowedPunct {
			return &ValidationError{
				Field:  "name",
				Reason: "contains disallowed whitespace, control, or delimiter characters",
			}
		}
	}

	return nil
}

func validateRequestMatch(match string) error {

	if match == "" {
		return nil
	}

	if len(match) > maxRequestMatchLen {
		return &ValidationError{
			Field:  "match",
			Reason: fmt.Sprintf("exceeds maximum length of %d bytes", maxRequestMatchLen),
		}
	}

	for i := range len(match) {
		b := match[i]
		if (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b == 0x7f {
			return &ValidationError{
				Field:  "match",
				Reason: "contains disallowed control characters",
			}
		}
	}

	return nil
}

func (r *Request) validatePrefixOptions(spec *format.VendorSpec, vendor Vendor, gen Generation, af AddressFamily) error {

	if r.Aggregate && r.HyperAggregate {
		return &ValidationError{Field: "aggregate", Reason: "aggregate (-A) and hyperaggregate (-H) are mutually exclusive"}
	}

	if r.Aggregate {
		allowFormatAgg := vendor == VendorFormat && r.Compat == CompatBgpq4 && gen == GenPrefixList
		if !gen.IsPrefixMode() || (!spec.SupportsAggregationFor(gen) && !allowFormatAgg) {
			return &ValidationError{Field: "aggregate", Reason: fmt.Sprintf("aggregation (-A) is not supported for %s %s", vendor, gen)}
		}
	}

	if r.HyperAggregate {
		if !gen.IsPrefixMode() {
			return &ValidationError{Field: "hyperaggregate", Reason: "hyperaggregation (-H) is supported only for prefix modes"}
		}

		if r.RefineLow > 0 || r.RefineHigh > 0 {
			return &ValidationError{Field: "hyperaggregate", Reason: "hyperaggregation (-H) is incompatible with refine (-r/-R)"}
		}
	}

	if af == Mixed {
		if err := r.validateMixedAF(spec, vendor, gen); err != nil {
			return err
		}
	}

	return r.validateMaskBounds(spec, vendor, gen, af)
}

func (r *Request) validateMixedAF(spec *format.VendorSpec, vendor Vendor, gen Generation) error {

	if !spec.SupportsMixedAF {
		return &ValidationError{Field: "address_family", Reason: fmt.Sprintf("mixed-af (-x) is not supported for %s", vendor)}
	}

	if !gen.IsPrefixMode() {
		return &ValidationError{Field: "address_family", Reason: "mixed-af (-x) is supported only for prefix modes"}
	}

	if r.MaxLen > 0 {
		return &ValidationError{Field: "max_length", Reason: "max-length (-m) cannot be used with mixed-af (-x)"}
	}

	if r.RefineLow > 0 || r.RefineHigh > 0 {
		return &ValidationError{Field: "refine", Reason: "refine (-r/-R) cannot be used with mixed-af (-x)"}
	}

	return nil
}

func (r *Request) validateMaskBounds(spec *format.VendorSpec, vendor Vendor, gen Generation, af AddressFamily) error {

	maxBits := uint8(32)
	if af == IPv6 {
		maxBits = 128
	}

	if r.MaxLen > maxBits {
		return &ValidationError{
			Field:  "max_length",
			Reason: fmt.Sprintf("value %d exceeds maximum %d for %s", r.MaxLen, maxBits, af),
		}
	}

	if r.RefineLow == 0 && r.RefineHigh == 0 {
		return nil
	}

	if !gen.IsPrefixMode() || !spec.SupportsRefineFor(gen) {
		return &ValidationError{
			Field:  "refine",
			Reason: fmt.Sprintf("refine (-r/-R) is not supported for %s %s", vendor, gen),
		}
	}

	hi := r.RefineHigh
	if hi == 0 {
		hi = maxBits
	}

	if r.RefineLow > maxBits || hi > maxBits {
		return &ValidationError{
			Field:  "refine",
			Reason: fmt.Sprintf("refine bounds %d..%d exceed maximum %d for %s", r.RefineLow, hi, maxBits, af),
		}
	}

	if r.RefineLow > hi {
		return &ValidationError{
			Field:  "refine_low",
			Reason: fmt.Sprintf("refine_low (%d) cannot exceed refine_high (%d)", r.RefineLow, hi),
		}
	}

	return nil
}

func (r *Request) validateVendorOptions(spec *format.VendorSpec, vendor Vendor, gen Generation, af AddressFamily) error {

	if r.Sequence && (!spec.SupportsSequence || !gen.IsPrefixMode()) {
		return &ValidationError{Field: "sequence", Reason: "sequence numbers (-s) are supported only for Cisco IOS and Arista EOS prefix modes"}
	}

	if r.Compat == CompatBgpq4 && gen == GenASSet && vendor == VendorJuniper {
		return &ValidationError{Field: "generation", Reason: "as-sets (-t) in bgpq4 mode are supported for JSON, OpenBGPD, and BIRD only"}
	}

	if r.ASDot && !spec.SupportsASDot {
		return &ValidationError{Field: "asdot", Reason: "asdot (-D) is supported only for Cisco IOS"}
	}

	if r.Match != "" && (!spec.SupportsMatch || gen != GenEACL) {
		return &ValidationError{Field: "match", Reason: "extra match conditions (-M) are supported only for Juniper route-filters (-E)"}
	}

	if gen == GenEACL && af == IPv6 && !spec.SupportsIPv6EACL {
		return &ValidationError{Field: "address_family", Reason: fmt.Sprintf("IPv6 is not supported for %s %s", vendor, gen)}
	}

	if err := r.validateASNOptions(spec, vendor, gen, af); err != nil {
		return err
	}

	if vendor == VendorFormat {
		if _, err := format.CompileCustom(r.CustomFormat); err != nil {
			return &ValidationError{Field: "custom_format", Reason: "invalid format string", Err: err}
		}
	}

	return nil
}

func (r *Request) validateASNOptions(spec *format.VendorSpec, vendor Vendor, gen Generation, af AddressFamily) error {

	if gen == GenASPath && r.ASNumber == 0 && !spec.SupportsZeroASPath {
		return &ValidationError{Field: "as_number", Reason: fmt.Sprintf("-f 0 is not supported for %s", vendor)}
	}

	if gen == GenOASPath && r.ASNumber == 0 {
		return &ValidationError{Field: "as_number", Reason: "outbound AS-path (-G) requires an ASN >= 1"}
	}

	if gen == GenASList && r.ASNumber == 0 {
		return &ValidationError{Field: "as_number", Reason: "origin AS-list (-H) requires an ASN >= 1"}
	}

	if r.ValidateASNs && !gen.IsASNMode() {
		return &ValidationError{Field: "validate_asns", Reason: "ASN validation (-w) is valid only for AS-path or AS-set modes"}
	}

	if (gen == GenASPath || gen == GenOASPath || gen == GenASList) && af == IPv6 && !r.ValidateASNs {
		return &ValidationError{Field: "address_family", Reason: "IPv6 (-6) with AS-path generation requires ASN validation (-w)"}
	}

	return nil
}

// ExpandRequest converts r into the vendor-agnostic [ExpandRequest] consumed by
// [Expander.Expand].
func (r *Request) ExpandRequest() *ExpandRequest {

	gen := r.effectiveGeneration()
	af := r.AddressFamily
	if af == "" {
		af = IPv4
	}

	asn32 := r.ASN32 || r.Compat == CompatBgpq4 || r.effectiveVendor() == VendorOpenBGPD
	return &ExpandRequest{
		Backend:                  r.Backend,
		Addr:                     r.Addr,
		Sources:                  r.Sources,
		Objects:                  r.Objects,
		Stoplist:                 r.Stoplist,
		AddressFamily:            af,
		ExpandPrefixes:           gen.IsPrefixMode(),
		ValidateASNs:             r.ValidateASNs,
		ASN32:                    asn32,
		AllowAS23456:             r.AllowAS23456,
		AllowSpecialASNs:         r.AllowSpecialASNs,
		MaxLen:                   r.MaxLen,
		MaxDepth:                 r.MaxDepth,
		Sequential:               r.Sequential,
		ParseOptions:             r.ParseOptions,
		MaxExpandedRangePrefixes: r.MaxExpandedRangePrefixes,
		MaxASNs:                  r.MaxASNs,
		UseAQuery:                r.UseAQuery && !r.RPKIDropInvalid,
		UseServerExclude:         r.UseServerExclude,
		RequireOrigins:           r.RPKIDropInvalid,
		ResolveUnknownOrigins:    r.RPKIDropInvalid && r.UnknownOriginPolicy == UnknownOriginLookup,
	}
}

// TransformOptions extracts the post-expansion [TransformOptions] for
// [Transformer.Transform].
func (r *Request) TransformOptions() *TransformOptions {

	return &TransformOptions{
		StripBogons:         r.StripBogons,
		RPKITable:           r.RPKITable,
		RPKIDropInvalid:     r.RPKIDropInvalid,
		UnknownOriginPolicy: r.UnknownOriginPolicy,
		RefineLow:           r.RefineLow,
		RefineHigh:          r.RefineHigh,
		Aggregate:           r.Aggregate,
		HyperAggregate:      r.HyperAggregate,
		MaxPrefixes:         r.MaxPrefixes,
	}
}

// FormatOptions converts r into [format.Options] for [Renderer.Render].
func (r *Request) FormatOptions() *format.Options {

	vendor := r.effectiveVendor()
	gen := r.effectiveGeneration()
	af := r.AddressFamily
	if af == "" {
		af = IPv4
	}

	asNum := r.ASNumber
	asn32 := r.ASN32 || r.Compat == CompatBgpq4 || vendor == VendorOpenBGPD
	if !asn32 && asNum.Is32Bit() {
		asNum = asn.TransitionASN
	}

	return &format.Options{
		Generation:             gen,
		Name:                   r.Name,
		IPv6:                   af == IPv6,
		MixedAF:                af == Mixed,
		ASNumber:               asNum,
		ASWidth:                r.ASWidth,
		ASWidthSet:             r.ASWidthSet,
		ASDot:                  r.ASDot,
		Sequence:               r.Sequence,
		Match:                  r.Match,
		CustomFormat:           r.CustomFormat,
		EscapeJSONSlash:        r.EscapeJSONSlash,
		NokiaOASPathOmitCommit: r.NokiaOASPathOmitCommit,
		NoDelete:               r.NoDelete,
		Bgpq4Format:            r.Compat == CompatBgpq4,
	}
}

func (r *Request) effectiveVendor() Vendor {
	if r.Vendor == "" {
		return VendorCisco
	}

	return r.Vendor
}

func (r *Request) effectiveGeneration() Generation {
	if r.Generation == "" {
		return GenPrefixList
	}

	return r.Generation
}

func (r *Request) effectiveAF() (AddressFamily, error) {

	if r.AddressFamily == "" {
		return IPv4, nil
	}

	switch r.AddressFamily {
	case IPv4, IPv6, Mixed:
		return r.AddressFamily, nil

	default:
		return "", &ValidationError{
			Field:  "address_family",
			Reason: fmt.Sprintf("unknown address family %q", r.AddressFamily),
		}
	}
}
