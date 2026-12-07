package rpki

import (
	"encoding/json"
)

//nolint:tagliatelle // RFC 8416 SLURM JSON schema mandates camelCase keys.
type rawSLURMValidationFilter struct {
	PrefixFilters []rawSLURMPrefixFilter `json:"prefixFilters"`
	// BGPsecFilters is accepted so RFC 8416 documents parse, and ignored,
	// since route origin validation has no use for it.
	BGPsecFilters []json.RawMessage `json:"bgpsecFilters"`
}
