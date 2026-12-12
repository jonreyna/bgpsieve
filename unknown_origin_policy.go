package bgpsieve

// UnknownOriginPolicy controls how origin-aware features (such as RPKI pruning)
// handle prefixes whose originating ASN is unknown (for example, static
// command-line prefixes or route-set members).
type UnknownOriginPolicy string

const (
	// UnknownOriginKeep retains origin-unknown prefixes unchanged (default).
	UnknownOriginKeep UnknownOriginPolicy = "keep"
	// UnknownOriginDrop drops origin-unknown prefixes when RPKI pruning is enabled.
	UnknownOriginDrop UnknownOriginPolicy = "drop"
	// UnknownOriginLookup queries IRRd via !r<prefix>,o during expansion to
	// discover origin ASNs for origin-unknown prefixes before validation.
	UnknownOriginLookup UnknownOriginPolicy = "lookup"
)

// IsValid reports whether p is empty (defaulting to [UnknownOriginKeep]) or
// one of the supported policy constants.
func (policy UnknownOriginPolicy) IsValid() bool {

	switch policy {
	case "", UnknownOriginKeep, UnknownOriginDrop, UnknownOriginLookup:
		return true

	default:
		return false
	}
}

func (policy UnknownOriginPolicy) effective() UnknownOriginPolicy {

	if policy == "" {
		return UnknownOriginKeep
	}

	return policy
}
