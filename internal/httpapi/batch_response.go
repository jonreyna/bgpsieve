package httpapi

// BatchResponse is the HTTP JSON payload returned by POST /v1/generate/batch.
type BatchResponse struct {
	// Results contains one outcome entry per input request in the original order.
	Results []BatchItemResult `json:"results"`
}
