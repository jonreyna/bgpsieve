package rpki

import (
	"encoding/json"
)

type rawVRPMetadata struct {
	BuildTime string `json:"buildtime"`
	//nolint:tagliatelle // Routinator VRP JSON schema uses camelCase generatedTime.
	GeneratedTime string          `json:"generatedTime"`
	Generated     json.RawMessage `json:"generated"`
}
