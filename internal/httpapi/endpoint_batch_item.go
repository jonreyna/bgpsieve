package httpapi

type endpointBatchItem struct {
	index   int
	request *endpointGenerateRequest
	err     error
}
