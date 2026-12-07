package rpki

import (
	"encoding/json"
)

type rawROAEntry struct {
	ASN       json.RawMessage `json:"asn"`
	Prefix    string          `json:"prefix"`
	MaxLength *int            `json:"maxLength"`
	TA        string          `json:"ta"`
}
