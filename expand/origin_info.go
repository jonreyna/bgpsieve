package expand

import (
	"github.com/jonreyna/bgpsieve/asn"
)

const (
	// OriginSourceIRR marks a prefix learned from an unpinned IRR query.
	OriginSourceIRR = "IRR"
	// OriginSourceStatic marks a prefix supplied directly on the command line or API.
	OriginSourceStatic = "static"
	// OriginSourceRouteSet marks a prefix expanded from an RPSL route-set.
	OriginSourceRouteSet = "route-set"
	// OriginSourceRPKI marks a prefix synthesized from a Valid RPKI ROA.
	OriginSourceRPKI = "RPKI"
)

// OriginInfo describes a prefix and its origins.
type OriginInfo = asn.OriginInfo
