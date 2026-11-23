package format

import "slices"

// VendorSpec pairs a stateless [Formatter] with static capability metadata.
// Request validation and service discovery endpoints (such as HTTP /v1/info)
// read supported modes and defaults directly from VendorSpec.
type VendorSpec struct {
	// Vendor is the unique identifier for this vendor dialect.
	Vendor Vendor
	// DisplayName is a human-readable label for documentation and APIs.
	DisplayName string
	// SupportedGenerations lists the [Generation] modes supported by this vendor.
	SupportedGenerations []Generation
	// DefaultASWidths maps ASN [Generation] modes to their default max ASNs per line.
	DefaultASWidths map[Generation]int
	// SupportsMixedAF reports whether mixed IPv4+IPv6 output (-x) is supported.
	SupportsMixedAF bool
	// SupportsAggregation maps prefix [Generation] modes to whether -A is supported.
	SupportsAggregation map[Generation]bool
	// SupportsRefine maps prefix [Generation] modes to whether -r/-R are supported.
	SupportsRefine map[Generation]bool
	// SupportsASDot reports whether Cisco-style 32-bit asdot notation (-D) is supported.
	SupportsASDot bool
	// SupportsSequence reports whether prefix-list sequence numbers (-s) are supported.
	SupportsSequence bool
	// SupportsMatch reports whether extra route-filter match conditions (-M) are supported.
	SupportsMatch bool
	// SupportsZeroASPath reports whether -f 0 (unanchored first AS) is supported.
	SupportsZeroASPath bool
	// SupportsIPv6EACL reports whether IPv6 is supported for [GenEACL] (-E).
	SupportsIPv6EACL bool
	// Formatter is the stateless renderer implementing this vendor dialect.
	Formatter Formatter
}

// SupportsGeneration reports whether s supports generation mode g.
func (s *VendorSpec) SupportsGeneration(g Generation) bool {
	return slices.Contains(s.SupportedGenerations, g)
}

// DefaultASWidth returns the default per-line ASN width for generation mode g,
// or 0 if no default is defined.
func (s *VendorSpec) DefaultASWidth(g Generation) int {
	if s.DefaultASWidths == nil {
		return 0
	}

	return s.DefaultASWidths[g]
}

// SupportsAggregationFor reports whether s supports -A aggregation for mode g.
func (s *VendorSpec) SupportsAggregationFor(g Generation) bool {
	if s.SupportsAggregation == nil {
		return false
	}

	return s.SupportsAggregation[g]
}

// SupportsRefineFor reports whether s supports -r/-R refinement for mode g.
func (s *VendorSpec) SupportsRefineFor(g Generation) bool {
	if s.SupportsRefine == nil {
		return false
	}

	return s.SupportsRefine[g]
}

func generationFlags(gens ...Generation) map[Generation]bool {

	m := make(map[Generation]bool, len(gens))
	for _, g := range gens {
		m[g] = true
	}

	return m
}

type widthDefault struct {
	gen   Generation
	width int
}

func asWidthDefaults(pairs ...widthDefault) map[Generation]int {

	m := make(map[Generation]int, len(pairs))
	for _, p := range pairs {
		m[p.gen] = p.width
	}

	return m
}
