package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/radix"
)

// serveAllowingAbort serves r with h and reports whether h aborted the
// response with http.ErrAbortHandler, which net/http's server turns into a
// connection reset. Any other panic is passed on.
//
//nolint:nonamedreturns // defer recover reports whether http.ErrAbortHandler panicked.
func serveAllowingAbort(handler http.Handler, writer http.ResponseWriter, request *http.Request) (aborted bool) {

	defer func() {

		recovered := recover()
		if recovered == nil {
			return
		}

		err, ok := recovered.(error)
		if !ok || !errors.Is(err, http.ErrAbortHandler) {
			panic(recovered)
		}

		aborted = true
	}()

	handler.ServeHTTP(writer, request)
	return false
}

// syncBuffer is a bytes.Buffer safe to write from a server goroutine and read
// from the test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (buffer *syncBuffer) Write(p []byte) (int, error) {

	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	return buffer.buf.Write(p)
}

func (buffer *syncBuffer) String() string {

	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	return buffer.buf.String()
}

// newOutputTestConfig returns a config with one local backend and no rate
// limits, for handlers whose expander is faked.
func newOutputTestConfig() *config.Config {

	cfg := config.Default()
	cfg.IRRd.DefaultBackend = "local"
	cfg.IRRd.Backends = map[string]string{"local": "127.0.0.1:43"}
	cfg.Limits.RateLimitRPMPerIP = 0
	cfg.Limits.NoCacheLimitRPMPerIP = 0
	return cfg
}

// newPrefixExpander returns an expander that gives each object the number of
// distinct /24s its name maps to in counts. Objects named in missing come back
// empty and listed in MissingObjects, the way IRRd reports a deleted AS-SET.
func newPrefixExpander(counts map[string]int, missing ...string) bgpsieve.ExpanderFunc {

	return bgpsieve.ExpanderFunc(func(_ context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {

		raw := &bgpsieve.RawResult{V4: radix.IPv4Tree(), ASNs: asn.NewSet()}
		for _, obj := range req.Objects {
			if slices.Contains(missing, obj) {
				raw.MissingObjects = append(raw.MissingObjects, obj)
			}

			for i := range counts[obj] {
				raw.V4.Insert(netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", len(obj), i)))
			}
		}

		return raw, nil
	})
}

func TestStreamFailureAfterHeadersResetsConnection(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name       string
		write      int
		renderErr  error
		wantStatus int
		wantBroken bool
	}{
		{
			name:       "complete_stream_over_one_flush",
			write:      40 << 10,
			wantStatus: http.StatusOK,
		},
		{
			name:       "render_error_after_first_flush",
			write:      40 << 10,
			renderErr:  errors.New("template failed"),
			wantStatus: http.StatusOK,
			wantBroken: true,
		},
		{
			name:       "output_over_64_mib_limit",
			write:      65 << 20,
			wantStatus: http.StatusOK,
			wantBroken: true,
		},
		{
			// Nothing was sent yet, so the client gets a problem, not a reset.
			name:       "render_error_before_first_flush",
			write:      1 << 10,
			renderErr:  errors.New("template failed"),
			wantStatus: http.StatusBadGateway,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			chunk := bytes.Repeat([]byte("a"), 1<<20)
			rend := bgpsieve.RendererFunc(func(_ context.Context, w io.Writer, _ *bgpsieve.Result, _ bgpsieve.Vendor, _ *format.Options) error {

				for left := test.write; left > 0; left -= len(chunk) {
					if _, err := w.Write(chunk[:min(left, len(chunk))]); err != nil {
						return err
					}
				}

				return test.renderErr
			})

			var logs syncBuffer
			srv := httptest.NewServer(httpapi.NewHandler(&httpapi.ServerDeps{
				Config:      newOutputTestConfig(),
				Version:     "test",
				Expander:    newPrefixExpander(map[string]int{"192.0.2.0/24": 1}),
				Transformer: bgpsieve.DefaultTransformer(),
				Renderer:    rend,
				Logger:      slog.New(slog.NewJSONHandler(&logs, nil)),
			}))
			t.Cleanup(srv.Close)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/v1/generate", strings.NewReader(`{"objects":["192.0.2.0/24"]}`))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}

			req.Header.Set("Accept", "text/plain")
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("POST /v1/generate: %v", err)
			}

			defer resp.Body.Close()
			if resp.StatusCode != test.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, test.wantStatus)
			}

			count, readErr := io.Copy(io.Discard, resp.Body)
			if test.wantBroken {
				if readErr == nil {
					t.Fatalf("read %d bytes and a clean end of body, want a broken transfer", count)
				}

				if got := logs.String(); !strings.Contains(got, `"status":"aborted"`) {
					t.Errorf("request log has no aborted status:\n%s", got)
				}

				return
			}

			if readErr != nil {
				t.Fatalf("read body: %v", readErr)
			}

			if test.wantStatus == http.StatusOK && count != int64(test.write) {
				t.Errorf("read %d bytes, want %d", count, test.write)
			}
		})
	}
}

func TestBatchItemsHonorFailOnMissing(t *testing.T) {

	t.Parallel()

	handler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:      newOutputTestConfig(),
		Version:     "test",
		Expander:    newPrefixExpander(map[string]int{"AS-HERE": 2}, "AS-GONE"),
		Transformer: bgpsieve.DefaultTransformer(),
	})

	body := `{"requests":[` +
		`{"objects":["AS-HERE"],"fail_on_missing":true},` +
		`{"objects":["AS-GONE"],"fail_on_missing":true},` +
		`{"objects":["AS-GONE"]}` +
		`]}`

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate/batch", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("batch status = %d, want 200; body %s", rec.Code, rec.Body.String())
	}

	var got httpapi.BatchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode batch: %v", err)
	}

	cases := []struct {
		name        string
		wantStatus  int
		wantEntries int
	}{
		{name: "present_object", wantEntries: 2},
		{name: "missing_object_with_fail_on_missing", wantStatus: http.StatusNotFound},
		{name: "missing_object_without_fail_on_missing", wantEntries: 0},
	}

	if len(got.Results) != len(cases) {
		t.Fatalf("got %d results, want %d", len(got.Results), len(cases))
	}

	for i, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			item := got.Results[i]
			if test.wantStatus != 0 {
				if item.Error == nil || item.Error.Status != test.wantStatus {
					t.Fatalf("item %d error = %+v, want status %d", i, item.Error, test.wantStatus)
				}

				if !strings.HasSuffix(item.Error.Type, "#not_found") {
					t.Errorf("item %d problem type = %q, want not_found", i, item.Error.Type)
				}

				return
			}

			if item.Error != nil || item.Result == nil {
				t.Fatalf("item %d = error %+v, result %v; want a result", i, item.Error, item.Result)
			}

			if len(item.Result.Entries) != test.wantEntries {
				t.Errorf("item %d has %d entries, want %d", i, len(item.Result.Entries), test.wantEntries)
			}
		})
	}
}

func TestServerMaxPrefixesCapsRequestsAndBatches(t *testing.T) {

	t.Parallel()

	cfg := newOutputTestConfig()
	cfg.Limits.MaxPrefixes = 3
	handler := httpapi.NewHandler(&httpapi.ServerDeps{
		Config:      cfg,
		Version:     "test",
		Expander:    newPrefixExpander(map[string]int{"AS-FIVE": 5, "AS-TWO": 2}),
		Transformer: bgpsieve.DefaultTransformer(),
	})

	cases := []struct {
		name       string
		body       string
		wantStatus int
	}{
		{name: "server_cap_applies_by_default", body: `{"objects":["AS-FIVE"]}`, wantStatus: http.StatusUnprocessableEntity},
		{name: "request_cannot_raise_the_cap", body: `{"objects":["AS-FIVE"],"max_prefixes":10}`, wantStatus: http.StatusUnprocessableEntity},
		{name: "request_can_lower_the_cap", body: `{"objects":["AS-TWO"],"max_prefixes":1}`, wantStatus: http.StatusUnprocessableEntity},
		{name: "under_the_cap", body: `{"objects":["AS-TWO"]}`, wantStatus: http.StatusOK},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate", strings.NewReader(test.body)))
			if rec.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, test.wantStatus, rec.Body.String())
			}
		})
	}

	t.Run("batch_items_share_the_cap", func(t *testing.T) {

		t.Parallel()

		rec := httptest.NewRecorder()
		body := `{"requests":[{"objects":["AS-TWO"]},{"objects":["AS-TWO"]}]}`
		handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/generate/batch", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("batch status = %d, want 200", rec.Code)
		}

		var got httpapi.BatchResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode batch: %v", err)
		}

		ok, limited := 0, 0
		for _, item := range got.Results {
			switch {
			case item.Result != nil:
				ok++

			case item.Error != nil && item.Error.Status == http.StatusUnprocessableEntity:
				limited++
			}
		}

		if ok != 1 || limited != 1 {
			t.Fatalf("got %d results and %d limit errors, want 1 and 1: %s", ok, limited, rec.Body.String())
		}
	})

	t.Run("status_reports_the_cap", func(t *testing.T) {

		t.Parallel()

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/status", http.NoBody))

		type statusLimits struct {
			MaxPrefixes int `json:"max_prefixes"`
		}

		var got struct {
			Limits statusLimits `json:"limits"`
		}

		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode status: %v", err)
		}

		if got.Limits.MaxPrefixes != 3 {
			t.Errorf("limits.max_prefixes = %d, want 3", got.Limits.MaxPrefixes)
		}
	})
}

// newTransformedResult runs prefixes through the default transformer, with
// aggregation when aggregate is set, so it has the entries a real response
// would.
func newTransformedResult(t *testing.T, aggregate bool, prefixes ...string) *bgpsieve.Result {

	t.Helper()

	raw := &bgpsieve.RawResult{V4: radix.IPv4Tree(), V6: radix.IPv6Tree(), ASNs: asn.NewSet()}
	for _, s := range prefixes {
		prefix := netip.MustParsePrefix(s)
		if prefix.Addr().Is4() {
			raw.V4.Insert(prefix)
			continue
		}

		raw.V6.Insert(prefix)
	}

	res, err := bgpsieve.DefaultTransformer().Transform(t.Context(), raw, &bgpsieve.TransformOptions{Aggregate: aggregate})
	if err != nil {
		t.Fatalf("Transform: %v", err)
	}

	return res
}

// entryDTOs lists res's entries the way the JSON API describes them.
func entryDTOs(res *bgpsieve.Result) []httpapi.GenerateEntryDTO {

	var out []httpapi.GenerateEntryDTO
	for _, tree := range []*radix.Tree{res.V4, res.V6} {
		for e := range tree.Entries() {
			dto := httpapi.GenerateEntryDTO{Prefix: e.Prefix.String(), Exact: !e.IsAggregate}
			if e.IsAggregate {
				dto.GreaterEqual = e.AggregateLow
				dto.LessEqual = e.AggregateHi
			}

			out = append(out, dto)
		}
	}

	return out
}

func TestGenerateJSONMatchesEncodingJSON(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name        string
		env         httpapi.GenerateResponse
		res         *bgpsieve.Result
		withEntries bool
	}{
		{
			name: "prefix_mode_with_exact_and_range_entries",
			env: httpapi.GenerateResponse{
				Vendor:     "cisco",
				Generation: "prefix-list",
				Name:       "NN",
				Config:     "ip prefix-list NN permit 192.0.2.0/24 le 25\n<&> \"quoted\" é\n",
				Stats:      httpapi.GenerateStatsDTO{IPv4Prefixes: 2, IPv6Prefixes: 1},
			},
			res:         newTransformedResult(t, true, "192.0.2.0/25", "192.0.2.128/25", "198.51.100.0/24", "2001:db8::/32"),
			withEntries: true,
		},
		{
			name:        "prefix_mode_without_entries",
			env:         httpapi.GenerateResponse{Vendor: "cisco", Generation: "prefix-list", Name: "NN"},
			res:         newTransformedResult(t, false),
			withEntries: true,
		},
		{
			name: "as_mode_with_asns",
			env: httpapi.GenerateResponse{
				Vendor:     "cisco",
				Generation: "as-path",
				Name:       "NN",
				Config:     "ip as-path access-list NN permit ^64500(_64500)*$\n",
				ASNs:       []uint32{64500, 64501},
			},
			res: newTransformedResult(t, false, "192.0.2.0/24"),
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			want := test.env
			if test.withEntries {
				want.Entries = entryDTOs(test.res)
			}

			wantJSON, err := json.Marshal(&want)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}

			var got bytes.Buffer
			env := test.env
			if err := httpapi.WriteGenerateJSON(&got, &env, test.res, test.withEntries); err != nil {
				t.Fatalf("WriteGenerateJSON: %v", err)
			}

			if got.String() != string(wantJSON) {
				t.Errorf("streamed JSON differs from encoding/json\n got: %s\nwant: %s", got.String(), wantJSON)
			}
		})
	}
}

func TestStreamedJSONStopsAtByteLimit(t *testing.T) {

	t.Parallel()

	res := newTransformedResult(t, false, "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
	cases := []struct {
		name     string
		maxBytes int
		wantErr  bool
	}{
		{name: "fits", maxBytes: 4096},
		{name: "entries_go_past_the_limit", maxBytes: 200, wantErr: true},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			env := httpapi.GenerateResponse{Vendor: "cisco", Generation: "prefix-list", Name: "NN", Config: strings.Repeat("x", 100)}
			err := httpapi.WriteGenerateJSON(httpapi.NewWriterLimited(io.Discard, test.maxBytes), &env, res, true)
			if test.wantErr {
				if !errors.Is(err, httpapi.ErrLimitExceeded) {
					t.Fatalf("err = %v, want ErrLimitExceeded", err)
				}

				return
			}

			if err != nil {
				t.Fatalf("WriteGenerateJSON: %v", err)
			}
		})
	}
}
