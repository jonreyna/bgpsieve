package rpki

import (
	"encoding/json"
)

type rawVRPMetadata struct {
	BuildTime     string          `json:"buildtime"`
	GeneratedTime string          `json:"generatedTime"`
	Generated     json.RawMessage `json:"generated"`
}
