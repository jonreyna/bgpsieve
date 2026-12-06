package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/go-kit/kit/endpoint"
	kithttp "github.com/go-kit/kit/transport/http"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/rpki"
)

const (
	maxBatchAuthDefault   = 50
	maxBatchItemWorkers   = 4
	maxBatchRequestBodies = 2 << 20 // 2 MiB
)

// BatchRequest is the HTTP JSON payload accepted by POST /v1/generate/batch.
type BatchRequest struct {
	// Requests lists the individual filter generation specifications to execute.
	Requests []GenerateRequest `json:"requests"`
}

// BatchResponse is the HTTP JSON payload returned by POST /v1/generate/batch.
type BatchResponse struct {
	// Results contains one outcome entry per input request in the original order.
	Results []BatchItemResult `json:"results"`
}

// BatchItemResult pairs an input index with either a rendered [GenerateResponse]
// or a structured RFC 9457 [BatchProblem] when that item failed.
type BatchItemResult struct {
	// Index is the zero-based position of the item in [BatchRequest.Requests].
	Index int `json:"index"`
	// ETag is the computed entity tag for the rendered item when it succeeded.
	ETag string `json:"etag,omitempty"`
	// CacheStatus reports HIT, MISS, or STALE for the item's raw IRR expansion.
	CacheStatus string `json:"cache_status,omitempty"`
	// Result holds the generated filter payload when the item succeeded.
	Result *GenerateResponse `json:"result,omitempty"`
	// Error holds RFC 9457 problem details when the item failed.
	Error *BatchProblem `json:"error,omitempty"`
}

// BatchProblem describes an RFC 9457 error scoped to a single batch item.
type BatchProblem struct {
	// Type is the problem type URI, a link to its section in docs/problems.md.
	Type string `json:"type"`
	// Title is the HTTP status phrase for Status.
	Title string `json:"title"`
	// Status is the equivalent HTTP status code for this item failure.
	Status int `json:"status"`
	// Detail explains why the item failed.
	Detail string `json:"detail"`
}

type endpointBatchItem struct {
	index   int
	request *endpointGenerateRequest
	err     error
}

type endpointBatchRequest struct {
	items   []endpointBatchItem
	isAdmin bool
}

type endpointBatchResponse struct {
	results []BatchItemResult
}

func decodeBatchRequest(deps *ServerDeps) kithttp.DecodeRequestFunc {

	return func(_ context.Context, r *http.Request) (any, error) {
		limited := io.LimitReader(r.Body, maxBatchRequestBodies+1)
		rawBody, err := io.ReadAll(limited)
		if err != nil {
			return nil, &bgpsieve.ValidationError{Field: "body", Reason: "failed to read request body"}
		}

		if len(rawBody) > maxBatchRequestBodies {
			return nil, &bgpsieve.ValidationError{Field: "body", Reason: "request body exceeds 2 MiB limit"}
		}

		var dto BatchRequest
		dec := json.NewDecoder(bytes.NewReader(rawBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&dto); err != nil {
			return nil, &bgpsieve.ValidationError{Field: "body", Reason: fmt.Sprintf("invalid JSON: %v", err)}
		}

		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, &bgpsieve.ValidationError{Field: "body", Reason: "unexpected trailing data after JSON payload"}
		}

		if len(dto.Requests) == 0 {
			return nil, &bgpsieve.ValidationError{Field: "requests", Reason: "at least one request is required"}
		}

		isAdmin := isAdminAuthorized(r, deps.Config.Security.AdminToken)
		maxItems := resolveBatchLimit(deps, isAdmin)
		if len(dto.Requests) > maxItems {
			return nil, fmt.Errorf("%w: batch size %d exceeds limit %d", ErrLimitExceeded, len(dto.Requests), maxItems)
		}

		items := make([]endpointBatchItem, len(dto.Requests))
		for i := range dto.Requests {
			greq, itemErr := buildEndpointRequest(deps, &dto.Requests[i], r)
			items[i] = endpointBatchItem{
				index:   i,
				request: greq,
				err:     itemErr,
			}
		}

		return &endpointBatchRequest{items: items, isAdmin: isAdmin}, nil
	}
}

func resolveBatchLimit(deps *ServerDeps, isAdmin bool) int {

	limit := deps.Config.Limits.MaxBatchUnauth
	if limit <= 0 {
		limit = 10
	}

	if isAdmin {
		return max(limit, maxBatchAuthDefault)
	}

	return limit
}

type batchTotals struct {
	mu       sync.Mutex
	v4       int
	v6       int
	asns     int
	queries  int
	anyHit   bool
	anyStale bool
	anyMiss  bool
}

func (b *batchTotals) add(out *BatchItemResult) {

	if out.Result == nil {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.v4 += out.Result.Stats.IPv4Prefixes
	b.v6 += out.Result.Stats.IPv6Prefixes
	b.asns += out.Result.Stats.ASNs
	b.queries += out.Result.Stats.IRRdQueries
	switch out.CacheStatus {
	case "HIT":
		b.anyHit = true

	case "STALE":
		b.anyStale = true

	default:
		b.anyMiss = true
	}
}

func makeBatchEndpoint(exp bgpsieve.Expander, xform bgpsieve.Transformer, rend bgpsieve.Renderer) endpoint.Endpoint {

	return func(ctx context.Context, request any) (any, error) {
		breq, ok := request.(*endpointBatchRequest)
		if !ok || breq == nil {
			return nil, bgpsieve.ErrNilRequest
		}

		tel := requestTelemetryFromContext(ctx)
		if tel != nil {
			tel.vendor = "batch"
			tel.generation = "batch"
		}

		results := make([]BatchItemResult, len(breq.items))
		workers := min(len(breq.items), maxBatchItemWorkers)
		sem := make(chan struct{}, workers)

		var (
			wg          sync.WaitGroup
			totals      batchTotals
			batchBudget atomic.Int64
		)

		batchBudget.Store(maxBatchTotalRenderBytes)
		for i := range breq.items {
			item := breq.items[i]
			wg.Go(func() {
				out := runBatchWorker(ctx, sem, item, &batchBudget, exp, xform, rend)
				results[item.index] = out
				totals.add(&out)
			})
		}

		wg.Wait()

		if tel != nil {
			tel.prefixesV4 = totals.v4
			tel.prefixesV6 = totals.v6
			tel.asns = totals.asns
			tel.irrdQueries = totals.queries
			tel.cacheStatus = summarizeBatchCacheStatus(totals.anyHit, totals.anyStale, totals.anyMiss)
		}

		return &endpointBatchResponse{results: results}, nil
	}
}

func runBatchWorker(
	ctx context.Context,
	sem chan struct{},
	item endpointBatchItem,
	batchBudget *atomic.Int64,
	exp bgpsieve.Expander,
	xform bgpsieve.Transformer,
	rend bgpsieve.Renderer,
) BatchItemResult {

	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()

	case <-ctx.Done():
		return BatchItemResult{
			Index: item.index,
			Error: toBatchProblem(ctx.Err()),
		}
	}

	return executeBatchItem(ctx, item, batchBudget, exp, xform, rend)
}

func executeBatchItem(
	ctx context.Context,
	item endpointBatchItem,
	batchBudget *atomic.Int64,
	exp bgpsieve.Expander,
	xform bgpsieve.Transformer,
	rend bgpsieve.Renderer,
) BatchItemResult {

	if item.err != nil {
		return BatchItemResult{
			Index: item.index,
			Error: toBatchProblem(item.err),
		}
	}

	if err := ctx.Err(); err != nil {
		return BatchItemResult{
			Index: item.index,
			Error: toBatchProblem(err),
		}
	}

	itemCtx, info := withCacheCallInfo(ctx)
	raw, err := exp.Expand(itemCtx, item.request.request.ExpandRequest())
	if err != nil {
		return BatchItemResult{
			Index: item.index,
			Error: toBatchProblem(err),
		}
	}

	rev := info.revision
	if rev == "" {
		rev = computeRawRevision(raw)
	}

	res, err := xform.Transform(itemCtx, raw, item.request.request.TransformOptions())
	if err != nil {
		return BatchItemResult{
			Index: item.index,
			Error: toBatchProblem(err),
		}
	}

	buf := newSharedLimitedBuffer(maxJSONRenderBytes, batchBudget)
	vendor := resolvedVendor(&item.request.request)
	if err := rend.Render(itemCtx, buf, res, vendor, item.request.request.FormatOptions()); err != nil {
		return BatchItemResult{
			Index: item.index,
			Error: toBatchProblem(err),
		}
	}

	gresp := &endpointGenerateResponse{
		request:     item.request.request,
		result:      res,
		accept:      "application/json",
		etag:        computeRequestETag(rev, item.request.rpkiRevision, &item.request.request, "application/json"),
		cacheStatus: info.status,
	}

	env := toGenerateEnvelope(gresp, buf.String())
	return BatchItemResult{
		Index:       item.index,
		ETag:        gresp.etag,
		CacheStatus: info.status.HeaderValue(),
		Result:      &env,
	}
}

func encodeBatchResponse(_ context.Context, w http.ResponseWriter, response any) error {

	resp, ok := response.(*endpointBatchResponse)
	if !ok || resp == nil {
		return errors.New("unexpected batch response type")
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	return json.NewEncoder(w).Encode(BatchResponse{Results: resp.results})
}

func toBatchProblem(err error) *BatchProblem {

	status := http.StatusBadGateway
	problemType := "upstream_error"
	detail := "upstream IRRd request failed"

	var valErr *bgpsieve.ValidationError
	switch {
	case errors.As(err, &valErr) || errors.Is(err, expander.ErrInvalidObject) || errors.Is(err, irrd.ErrInvalidSource):
		status = http.StatusBadRequest
		problemType = "validation_error"
		detail = err.Error()

	case isLimitExceededErr(err):
		status = http.StatusUnprocessableEntity
		problemType = "limit_exceeded"
		detail = err.Error()

	case errors.Is(err, context.DeadlineExceeded):
		status = http.StatusGatewayTimeout
		problemType = "upstream_timeout"
		detail = "upstream IRRd request timed out"

	case errors.Is(err, irrd.ErrCircuitOpen):
		status = http.StatusServiceUnavailable
		problemType = "upstream_unavailable"
		detail = "upstream IRRd circuit breaker is open"

	case errors.Is(err, rpki.ErrStaleData):
		status = http.StatusServiceUnavailable
		problemType = "rpki_stale"
		detail = err.Error()
	}

	return &BatchProblem{
		Type:   problemTypeURI(problemType),
		Title:  http.StatusText(status),
		Status: status,
		Detail: detail,
	}
}

func summarizeBatchCacheStatus(anyHit, anyStale, anyMiss bool) string {

	switch {
	case anyStale:
		return "STALE"

	case anyHit && !anyMiss:
		return "HIT"

	default:
		return "MISS"
	}
}
