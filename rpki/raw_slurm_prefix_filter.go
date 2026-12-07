package rpki

import (
	"encoding/json"
)

type rawSLURMPrefixFilter struct {
	Prefix  string          `json:"prefix"`
	ASN     json.RawMessage `json:"asn"`
	Comment string          `json:"comment"`
}
