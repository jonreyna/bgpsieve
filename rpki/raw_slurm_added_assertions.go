package rpki

import (
	"encoding/json"
)

//nolint:tagliatelle // RFC 8416 SLURM JSON schema mandates camelCase keys.
type rawSLURMAddedAssertions struct {
	PrefixAssertions []rawSLURMPrefixAssertion `json:"prefixAssertions"`
	// BGPsecAssertions is accepted so RFC 8416 documents parse, and ignored,
	// since route origin validation has no use for it.
	BGPsecAssertions []json.RawMessage `json:"bgpsecAssertions"`
}
