package httpapi

type endpointBatchRequest struct {
	items   []endpointBatchItem
	isAdmin bool
}
