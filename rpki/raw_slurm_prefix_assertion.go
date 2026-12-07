package rpki

import (
	"encoding/json"
)

type rawSLURMPrefixAssertion struct {
	ASN             json.RawMessage `json:"asn"`
	Prefix          string          `json:"prefix"`
	MaxPrefixLength *int            `json:"maxPrefixLength"`
	Comment         string          `json:"comment"`
}
