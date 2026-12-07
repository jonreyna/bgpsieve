package httpapi

import (
	"bufio"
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

	// filter supplies Result's prefix entries, which are streamed when the
	// batch is encoded; nil for failed items and AS-mode results.
	filter *bgpsieve.Result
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

// makeBatchEndpoint runs batch items on up to maxBatchItemWorkers goroutines.
// The items share two budgets: maxBatchTotalRenderBytes of rendered config,
// and maxPrefixes emitted prefixes (no shared prefix cap when it is zero).
func makeBatchEndpoint(exp bgpsieve.Expander, xform bgpsieve.Transformer, rend bgpsieve.Renderer, maxPrefixes int) endpoint.Endpoint {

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
			wg     sync.WaitGroup
			totals batchTotals
			budget batchBudget
		)

		budget.renderBytes.Store(maxBatchTotalRenderBytes)
		if maxPrefixes > 0 {
			budget.prefixes = &atomic.Int64{}
			budget.prefixes.Store(int64(maxPrefixes))
			budget.maxPrefixes = maxPrefixes
		}

		for i := range breq.items {
			item := breq.items[i]
			wg.Go(func() {
				out := runBatchWorker(ctx, sem, item, &budget, exp, xform, rend)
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
	budget *batchBudget,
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

	return executeBatchItem(ctx, item, budget, exp, xform, rend)
}

func executeBatchItem(
	ctx context.Context,
	item endpointBatchItem,
	budget *batchBudget,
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
	if err == nil {
		err = item.request.request.CheckMissing(raw, res)
	}

	prefixes := resultEntryCount(res)
	if err == nil {
		err = budget.takePrefixes(prefixes)
	}

	if err != nil {
		return BatchItemResult{
			Index: item.index,
			Error: toBatchProblem(err),
		}
	}

	buf := newSharedLimitedBuffer(maxJSONRenderBytes, &budget.renderBytes)
	vendor := resolvedVendor(&item.request.request)
	if err := rend.Render(itemCtx, buf, res, vendor, item.request.request.FormatOptions()); err != nil {
		budget.returnPrefixes(prefixes)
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
	out := BatchItemResult{
		Index:       item.index,
		ETag:        gresp.etag,
		CacheStatus: info.status.HeaderValue(),
		Result:      &env,
	}

	if resolvedGeneration(&item.request.request).IsPrefixMode() {
		out.filter = res
	}

	return out
}

// encodeBatchResponse streams the batch as JSON. Once the 200 is sent, a
// failure part way through resets the connection rather than ending the body
// early.
func encodeBatchResponse(ctx context.Context, w http.ResponseWriter, response any) error {

	resp, ok := response.(*endpointBatchResponse)
	if !ok || resp == nil {
		return errors.New("unexpected batch response type")
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(newWriterLimited(w, maxJSONResponseBytes), 32*1024)
	if err := writeBatchJSON(bw, resp.results); err != nil {
		abortResponse(ctx, fmt.Errorf("batch JSON body after headers were sent: %w", err))
	}

	return nil
}

// writeBatchJSON writes results as a [BatchResponse] object and flushes bw.
func writeBatchJSON(bw *bufio.Writer, results []BatchItemResult) error {

	if _, err := bw.WriteString(`{"results":[`); err != nil {
		return err
	}

	for i := range results {
		if i > 0 {
			if err := bw.WriteByte(','); err != nil {
				return err
			}
		}

		if err := writeBatchItemJSON(bw, &results[i]); err != nil {
			return err
		}
	}

	if _, err := bw.WriteString("]}\n"); err != nil {
		return err
	}

	return bw.Flush()
}

// writeBatchItemJSON writes one item with its fields in encoding/json order:
// a successful item has no error, so its result is the last field.
func writeBatchItemJSON(bw *bufio.Writer, item *BatchItemResult) error {

	if item.Result == nil {
		b, err := json.Marshal(item)
		if err != nil {
			return err
		}

		_, err = bw.Write(b)
		return err
	}

	shell := *item
	shell.Result = nil
	head, err := json.Marshal(&shell)
	if err != nil {
		return err
	}

	body, err := newGenerateJSON(item.Result, item.filter, item.filter != nil)
	if err != nil {
		return err
	}

	if _, err := bw.Write(head[:len(head)-1]); err != nil {
		return err
	}

	if _, err := bw.WriteString(`,"result":`); err != nil {
		return err
	}

	if err := body.writeTo(bw); err != nil {
		return err
	}

	return bw.WriteByte('}')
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

	case errors.Is(err, bgpsieve.ErrObjectMissing) || errors.Is(err, bgpsieve.ErrAllInvalid):
		status = http.StatusNotFound
		problemType = "not_found"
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
