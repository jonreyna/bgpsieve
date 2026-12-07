package rpki

import (
	"encoding/json"
)

type rawROAEntry struct {
	ASN    json.RawMessage `json:"asn"`
	Prefix string          `json:"prefix"`
	//nolint:tagliatelle // Validator VRP JSON schema uses camelCase maxLength.
	MaxLength *int   `json:"maxLength"`
	TA        string `json:"ta"`
}
