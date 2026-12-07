package httpapi

// GenerateResponse is the JSON response envelope returned by POST /v1/generate
// and GET /v1/* endpoints when Accept does not prefer text/plain.
type GenerateResponse struct {
	// Vendor is the resolved vendor name.
	Vendor string `json:"vendor"`
	// Generation is the resolved generation mode.
	Generation string `json:"generation"`
	// Name is the resolved list or policy name.
	Name string `json:"name"`
	// AddressFamily is the resolved address family.
	AddressFamily string `json:"address_family"`
	// Stats reports expansion, transformation, and cache metadata.
	Stats GenerateStatsDTO `json:"stats"`
	// Config holds the rendered vendor configuration text.
	Config string `json:"config"`
	// Entries holds structured prefix entries for prefix-mode responses.
	Entries []GenerateEntryDTO `json:"entries,omitempty"`
	// ASNs holds sorted numeric ASNs for AS-mode responses.
	ASNs []uint32 `json:"asns,omitempty"`
}
