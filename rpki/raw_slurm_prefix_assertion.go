package rpki

import (
	"encoding/json"
)

type rawSLURMPrefixAssertion struct {
	ASN    json.RawMessage `json:"asn"`
	Prefix string          `json:"prefix"`
	//nolint:tagliatelle // RFC 8416 SLURM JSON schema uses camelCase maxPrefixLength.
	MaxPrefixLength *int   `json:"maxPrefixLength"`
	Comment         string `json:"comment"`
}
