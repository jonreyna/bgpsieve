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
	"github.com/go-kit/kit/ratelimit"
	kithttp "github.com/go-kit/kit/transport/http"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/expand"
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

func decodeBatchRequest(deps *ServerDeps) kithttp.DecodeRequestFunc {

	return func(_ context.Context, request *http.Request) (any, error) {

		limited := io.LimitReader(request.Body, maxBatchRequestBodies+1)
		rawBody, err := io.ReadAll(limited)
		if err != nil {
			return nil, &bgpsieve.ErrorValidation{Field: fieldBody, Reason: "failed to read request body"}
		}

		if len(rawBody) > maxBatchRequestBodies {
			return nil, &bgpsieve.ErrorValidation{Field: fieldBody, Reason: "request body exceeds 2 MiB limit"}
		}

		var dto BatchRequest
		dec := json.NewDecoder(bytes.NewReader(rawBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&dto); err != nil {
			return nil, &bgpsieve.ErrorValidation{Field: fieldBody, Reason: fmt.Sprintf("invalid JSON: %v", err)}
		}

		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, &bgpsieve.ErrorValidation{Field: fieldBody, Reason: "unexpected trailing data after JSON payload"}
		}

		if len(dto.Requests) == 0 {
			return nil, &bgpsieve.ErrorValidation{Field: "requests", Reason: "at least one request is required"}
		}

		isAdmin := isAdminAuthorized(request, deps.Config.Security.AdminToken)
		maxItems := resolveBatchLimit(deps, isAdmin)
		if len(dto.Requests) > maxItems {
			return nil, fmt.Errorf("%w: batch size %d exceeds limit %d", ErrLimitExceeded, len(dto.Requests), maxItems)
		}

		snapshot := sync.OnceValues(func() (*validatorSnapshot, error) {

			table, digest, err := deps.RPKIStore.Table()
			return &validatorSnapshot{table: table, digest: digest}, err
		})
		read := func() (*rpki.Table, string, error) {
			policy, err := snapshot()
			return policy.table, policy.digest, err
		}
		items := make([]endpointBatchItem, len(dto.Requests))
		for i := range dto.Requests {
			greq, itemErr := buildEndpointRequest(deps, &dto.Requests[i], request, read)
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

// makeBatchEndpoint runs batch items on up to maxBatchItemWorkers goroutines.
// The items share two budgets: maxBatchTotalRenderBytes of rendered config,
// and maxPrefixes emitted prefixes (no shared prefix cap when it is zero).
func makeBatchEndpoint(
	exp bgpsieve.Expander,
	xform bgpsieve.Transformer,
	rend bgpsieve.Renderer,
	maxPrefixes int,
) endpoint.Endpoint {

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
			group  sync.WaitGroup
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
			group.Go(func() {
				out := runBatchWorker(ctx, sem, item, &budget, exp, xform, rend)
				results[item.index] = out
				totals.add(&out)
			})
		}

		group.Wait()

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

func batchItemError(index int, err error) BatchItemResult {
	return BatchItemResult{Index: index, Error: toBatchProblem(err)}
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
		return batchItemError(item.index, item.err)
	}

	if err := ctx.Err(); err != nil {
		return batchItemError(item.index, err)
	}

	itemCtx, info := withCacheCallInfo(ctx)
	raw, err := exp.Expand(itemCtx, item.request.request.ExpandRequest())
	if err != nil {
		return batchItemError(item.index, err)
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
		return batchItemError(item.index, err)
	}

	buf := newBufferLimitedShared(maxJSONRenderBytes, &budget.renderBytes)
	vendor := resolvedVendor(&item.request.request)
	if err := rend.Render(itemCtx, buf, res, vendor, item.request.request.FormatOptions()); err != nil {
		budget.returnPrefixes(prefixes)
		return batchItemError(item.index, err)
	}

	gresp := &endpointGenerateResponse{
		request:     item.request.request,
		result:      res,
		accept:      "application/json",
		etag:        computeRequestETag(rev, item.request, "application/json"),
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
func encodeBatchResponse(ctx context.Context, writer http.ResponseWriter, response any) error {

	resp, ok := response.(*endpointBatchResponse)
	if !ok || resp == nil {
		return fmt.Errorf("%w: unexpected batch response type %T", errUnexpectedResponse, response)
	}

	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Cache-Control", "private, no-store")
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(newWriteLimit(writer, maxJSONResponseBytes), streamBufSize)
	if err := writeBatchJSON(bw, resp.results); err != nil {
		abortResponse(ctx, fmt.Errorf("batch JSON body after headers were sent: %w", err))
	}

	return nil
}

// writeBatchJSON writes results as a [BatchResponse] object and flushes bw.
func writeBatchJSON(buffered *bufio.Writer, results []BatchItemResult) error {

	if _, err := buffered.WriteString(`{"results":[`); err != nil {
		return fmt.Errorf("write batch JSON prefix: %w", err)
	}

	for i := range results {
		if i > 0 {
			if err := buffered.WriteByte(','); err != nil {
				return fmt.Errorf("write batch JSON separator: %w", err)
			}
		}

		if err := writeBatchItemJSON(buffered, &results[i]); err != nil {
			return err
		}
	}

	if _, err := buffered.WriteString("]}\n"); err != nil {
		return fmt.Errorf("write batch JSON suffix: %w", err)
	}

	if err := buffered.Flush(); err != nil {
		return fmt.Errorf("flush batch JSON: %w", err)
	}

	return nil
}

// writeBatchItemJSON writes one item with its fields in encoding/json order:
// a successful item has no error, so its result is the last field.
func writeBatchItemJSON(buffered *bufio.Writer, item *BatchItemResult) error {

	if item.Result == nil {
		b, err := json.Marshal(item)
		if err != nil {
			return fmt.Errorf("marshal batch item: %w", err)
		}

		if _, err := buffered.Write(b); err != nil {
			return fmt.Errorf("write batch item: %w", err)
		}

		return nil
	}

	shell := *item
	shell.Result = nil
	head, err := json.Marshal(&shell)
	if err != nil {
		return fmt.Errorf("marshal batch item shell: %w", err)
	}

	body, err := newGenerateJSON(item.Result, item.filter, item.filter != nil)
	if err != nil {
		return err
	}

	if _, err := buffered.Write(head[:len(head)-1]); err != nil {
		return fmt.Errorf("write batch item shell: %w", err)
	}

	if _, err := buffered.WriteString(`,"result":`); err != nil {
		return fmt.Errorf("write batch item result key: %w", err)
	}

	if err := body.writeTo(buffered); err != nil {
		return err
	}

	if err := buffered.WriteByte('}'); err != nil {
		return fmt.Errorf("write batch item closing brace: %w", err)
	}

	return nil
}

func toBatchProblem(err error) *BatchProblem {

	status := http.StatusBadGateway
	problemType := "upstream_error"
	detail := "upstream IRRd request failed"

	var valErr *bgpsieve.ErrorValidation
	switch {
	case errors.As(err, &valErr) || errors.Is(err, expand.ErrInvalidObject) || errors.Is(err, irrd.ErrInvalidSource):
		status = http.StatusBadRequest
		problemType = "validation_error"
		detail = err.Error()

	case errors.Is(err, bgpsieve.ErrObjectMissing) || errors.Is(err, bgpsieve.ErrAllInvalid):
		status = http.StatusNotFound
		problemType = "not_found"
		detail = err.Error()

	case errors.Is(err, ratelimit.ErrLimited):
		status = http.StatusTooManyRequests
		problemType = "rate_limited"
		detail = "rate limit exceeded"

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
		return string(CacheStatusStale)

	case anyHit && !anyMiss:
		return string(CacheStatusHit)

	default:
		return string(CacheStatusMiss)
	}
}
