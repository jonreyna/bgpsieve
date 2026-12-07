package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/radix"
)

func TestSecurityInputValidationHardening(t *testing.T) {

	t.Parallel()

	stack := newTestStack(t, func(c *config.Config) {
		c.Limits.MaxExpandedRangePrefixes = 8
	})

	cases := []struct {
		name     string
		body     string
		wantCode int
	}{
		{
			name:     "name_newline_injection",
			body:     `{"name":"GOOD\nip prefix-list EVIL permit 0.0.0.0/0","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "name_brace_injection",
			body:     `{"vendor":"juniper","name":"bad{stanza}","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "name_too_long",
			body:     `{"name":"` + strings.Repeat("A", 129) + `","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "match_newline_escape_injection",
			body:     `{"vendor":"juniper","generation":"eacl","match":"community foo\\n} then accept;","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "match_brace_injection",
			body:     `{"vendor":"juniper","generation":"eacl","match":"community foo } then accept {","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "custom_format_too_long",
			body:     `{"vendor":"format","custom_format":"` + strings.Repeat("x", 513) + `","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "sources_limit_exceeded",
			body:     `{"sources":["S1","S2","S3","S4","S5","S6","S7","S8","S9","S10","S11","S12","S13","S14","S15","S16","S17"],"objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:     "cumulative_range_expansion_limit",
			body:     `{"objects":["81.9.0.0/24^25-26","81.9.1.0/24^25-26"]}`,
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:     "duplicate_range_expansion_limit",
			body:     `{"objects":["81.9.0.0/24^25-26","81.9.0.0/24^25-26"]}`,
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:     "match_c_comment_injection",
			body:     `{"vendor":"juniper","generation":"eacl","match":"/* comment","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "match_hash_comment_injection",
			body:     `{"vendor":"juniper","generation":"eacl","match":"community foo # comment","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "match_semicolon_injection",
			body:     `{"vendor":"juniper","generation":"eacl","match":"community foo; accept","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "match_raw_newline_injection",
			body:     "{\"vendor\":\"juniper\",\"generation\":\"eacl\",\"match\":\"community foo\\naccept\",\"objects\":[\"81.9.0.0/24\"]}",
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "match_unicode_nel_control",
			body:     "{\"vendor\":\"juniper\",\"generation\":\"eacl\",\"match\":\"community foo\u0085accept\",\"objects\":[\"81.9.0.0/24\"]}",
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "match_unicode_bidi_override",
			body:     "{\"vendor\":\"juniper\",\"generation\":\"eacl\",\"match\":\"community foo\u202eaccept\",\"objects\":[\"81.9.0.0/24\"]}",
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "match_too_long",
			body:     `{"vendor":"juniper","generation":"eacl","match":"` + strings.Repeat("x", 257) + `","objects":["81.9.0.0/24"]}`,
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			stack.handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantCode, rec.Body.String())
			}

			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
			}
		})
	}
}

func TestPerIPLimiterHardening(t *testing.T) {

	t.Parallel()

	t.Run("ipv6_bucketed_by_slash64", func(t *testing.T) {
		t.Parallel()

		lim := httpapi.NewPerIPLimiter(2, 1, 100)
		if !lim.Allow("2001:db8:abcd:1::1", false) {
			t.Fatal("first /64 request should pass")
		}

		if !lim.Allow("2001:db8:abcd:1::2", false) {
			t.Fatal("second /64 request should pass")
		}

		if lim.Allow("2001:db8:abcd:1::ffff", false) {
			t.Fatal("third request from same /64 should be limited")
		}

		if lim.TrackedIPs() != 1 {
			t.Fatalf("TrackedIPs = %d, want 1 shared /64 bucket", lim.TrackedIPs())
		}
	})

	t.Run("std_denial_does_not_leak_nocache_token", func(t *testing.T) {
		t.Parallel()

		lim := httpapi.NewPerIPLimiter(1, 1, 10)
		// Consume the 1 std token with a normal request.
		if !lim.Allow("198.51.100.1", false) {
			t.Fatal("first std request should pass")
		}

		// Denied by std; must NOT burn the scarce noCache token.
		if lim.Allow("198.51.100.1", true) {
			t.Fatal("second request should be denied by std bucket")
		}

		// High-std / scarce-noCache limiter proves std denial leaves noCache untouched:
		// 600 RPM = 10 std tokens/sec, while noCache stays 1 RPM (~0.016/sec).
		limNoLeak := httpapi.NewPerIPLimiter(600, 1, 10)
		if !limNoLeak.AllowN("198.51.100.3", false, 600) {
			t.Fatal("draining initial 600 std tokens should pass")
		}

		if limNoLeak.Allow("198.51.100.3", true) {
			t.Fatal("std exhaustion must deny noCache request")
		}

		// Waiting 150ms refills ~1.5 std tokens while noCache refills ~0.002 tokens.
		// If the denied call had burned the 1 noCache token, this next request would fail.
		time.Sleep(150 * time.Millisecond)
		if !limNoLeak.Allow("198.51.100.3", true) {
			t.Fatal("std denial leaked the scarce noCache token")
		}

		// Reverse rollback check: noCache denial must not leak std tokens.
		lim2 := httpapi.NewPerIPLimiter(2, 1, 10)
		if lim2.AllowN("198.51.100.2", true, 2) {
			t.Fatal("AllowN(2) with noCache burst=1 must deny")
		}

		// Both std tokens must still be available because AllowN rolled back.
		if !lim2.AllowN("198.51.100.2", false, 2) {
			t.Fatal("std tokens were leaked when noCache rejected")
		}
	})

	t.Run("batch_charges_per_item_tokens", func(t *testing.T) {
		t.Parallel()

		st := newTestStack(t, func(c *config.Config) {
			c.Limits.RateLimitRPMPerIP = 2
			c.Limits.MaxBatchUnauth = 5
		})

		// 3-item unauth batch exceeds burst=2 and must return 429.
		body := `{"requests":[{"objects":["81.9.0.0/24"]},{"objects":["81.9.0.0/24"]},{"objects":["81.9.0.0/24"]}]}`
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate/batch", strings.NewReader(body))
		req.RemoteAddr = "198.51.100.99:5555"
		rec := httptest.NewRecorder()
		st.handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("admin_endpoint_rate_limited", func(t *testing.T) {
		t.Parallel()

		st := newTestStack(t, func(c *config.Config) {
			c.Security.AdminToken = "secret-admin"
			c.Limits.RateLimitRPMPerIP = 1
		})

		req1 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/cache/stats", http.NoBody)
		req1.RemoteAddr = "198.51.100.88:1234"
		rec1 := httptest.NewRecorder()
		st.handler.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusUnauthorized {
			t.Fatalf("first unauth status = %d, want 401", rec1.Code)
		}

		req2 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/cache/stats", http.NoBody)
		req2.RemoteAddr = "198.51.100.88:1234"
		rec2 := httptest.NewRecorder()
		st.handler.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusTooManyRequests {
			t.Fatalf("second unauth status = %d, want 429", rec2.Code)
		}
	})
}

func TestCacheKeyAndMemoryCacheByteBudget(t *testing.T) {

	t.Parallel()

	base := &bgpsieve.ExpandRequest{
		Backend:                  "ntt",
		AddressFamily:            bgpsieve.IPv4,
		Objects:                  []string{"AS20597"},
		MaxASNs:                  15000,
		MaxExpandedRangePrefixes: 65536,
	}

	seqCopy := *base
	seqCopy.Sequential = true
	if httpapi.CacheKey(base) != httpapi.CacheKey(&seqCopy) {
		t.Fatal("CacheKey must not vary by Sequential flag")
	}

	emptyAF := *base
	emptyAF.AddressFamily = ""
	if httpapi.CacheKey(base) != httpapi.CacheKey(&emptyAF) {
		t.Fatal("CacheKey must normalize empty AddressFamily to IPv4")
	}

	adminCopy := *base
	adminCopy.MaxASNs = 0
	if httpapi.CacheKey(base) == httpapi.CacheKey(&adminCopy) {
		t.Fatal("CacheKey must partition by MaxASNs to prevent admin/unauth bypass")
	}

	// Verify MemoryCache enforces byte budget and skips entries exceeding maxBytes/2.
	mc := httpapi.NewMemoryCache(100, 10*time.Minute, 20*time.Minute)
	mc.SetMaxBytes(2048)

	makeEntry := func(n int) *httpapi.CachedExpansion {
		tr := radix.NewTree(false)
		for i := range n {
			tr.Insert(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i / 256), byte(i % 256)}), 32))
		}

		return &httpapi.CachedExpansion{
			Raw:        &bgpsieve.RawResult{V4: tr, ASNs: asn.NewSet()},
			ExpiresAt:  time.Now().Add(10 * time.Minute),
			StaleUntil: time.Now().Add(20 * time.Minute),
		}
	}

	// Oversized entry (>1024 bytes) is skipped.
	mc.Set(context.Background(), "huge", makeEntry(30))
	if mc.Stats().Entries != 0 {
		t.Fatalf("oversized entry should be skipped, got entries=%d", mc.Stats().Entries)
	}

	// Multiple medium entries (~576 bytes each) trigger byte-budget LRU eviction.
	mc.Set(context.Background(), "k1", makeEntry(5))
	mc.Set(context.Background(), "k2", makeEntry(5))
	mc.Set(context.Background(), "k3", makeEntry(5))
	mc.Set(context.Background(), "k4", makeEntry(5))
	if mc.Stats().Evictions == 0 {
		t.Fatal("expected byte-budget LRU evictions")
	}
}

func TestCacheMiddlewareCancellationStaleFilterAndL2Coalescing(t *testing.T) {

	t.Parallel()

	t.Run("precancelled_context_never_calls_upstream", func(t *testing.T) {
		t.Parallel()

		var calls atomic.Int32
		mc := httpapi.NewMemoryCache(32, 10*time.Minute, 20*time.Minute)
		exp := httpapi.MiddlewareExpanderCache(mc, &httpapi.CacheMiddlewareOptions{
			TTL:      10 * time.Minute,
			StaleTTL: 20 * time.Minute,
		})(bgpsieve.ExpanderFunc(func(_ context.Context, _ *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			calls.Add(1)
			return &bgpsieve.RawResult{V4: radix.NewTree(false), ASNs: asn.NewSet(), IRRdQueries: 1}, nil
		}))

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := exp.Expand(ctx, &bgpsieve.ExpandRequest{Objects: []string{"AS20597"}}); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}

		// Give any mistakenly spawned detached goroutine a brief scheduling window to prove it did not run.
		time.Sleep(15 * time.Millisecond)
		if calls.Load() != 0 {
			t.Fatalf("upstream called %d times on pre-cancelled context, want 0", calls.Load())
		}
	})

	t.Run("stale_fallback_does_not_swallow_deterministic_errors", func(t *testing.T) {
		t.Parallel()

		now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
		var clockMu sync.Mutex
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		mc := httpapi.NewMemoryCache(32, 5*time.Minute, 60*time.Minute)
		var failErr error
		exp := httpapi.MiddlewareExpanderCache(mc, &httpapi.CacheMiddlewareOptions{
			TTL:      5 * time.Minute,
			StaleTTL: 60 * time.Minute,
			Now:      clock,
		})(bgpsieve.ExpanderFunc(func(_ context.Context, _ *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			if failErr != nil {
				return nil, failErr
			}

			return &bgpsieve.RawResult{V4: radix.NewTree(false), ASNs: asn.NewSet(), IRRdQueries: 1}, nil
		}))

		req := &bgpsieve.ExpandRequest{Backend: "ntt", Objects: []string{"AS20597"}}
		if _, err := exp.Expand(context.Background(), req); err != nil {
			t.Fatalf("initial expand: %v", err)
		}

		// Expire fresh TTL while staying within StaleTTL.
		clockMu.Lock()
		now = now.Add(10 * time.Minute)
		clockMu.Unlock()

		failErr = expander.ErrTooManyASNs
		if _, err := exp.Expand(context.Background(), req); !errors.Is(err, expander.ErrTooManyASNs) {
			t.Fatalf("err = %v, want ErrTooManyASNs (must not serve stale)", err)
		}

		failErr = irrd.ErrInvalidSource
		if _, err := exp.Expand(context.Background(), req); !errors.Is(err, irrd.ErrInvalidSource) {
			t.Fatalf("err = %v, want ErrInvalidSource (must not serve stale)", err)
		}
	})
}

func TestVaryHeadersAndCircuitBreakerExemptsInvalidSource(t *testing.T) {

	t.Parallel()

	// Verify circuit breaker does NOT open after repeated client ErrInvalidSource errors.
	var tripped atomic.Int32
	q := irrd.MiddlewareQuerierPolite(irrd.PoliteConfig{
		FailureThreshold: 2,
		OpenDuration:     time.Minute,
		MaxConcurrent:    4,
		OnCircuitState: func(_ context.Context, _ string, state irrd.CircuitState) {
			if state == irrd.CircuitOpen {
				tripped.Add(1)
			}
		},
	})(irrd.QuerierFunc(func(_ context.Context, _ *irrd.BatchRequest) ([]irrd.Response, error) {
		return nil, irrd.ErrInvalidSource
	}))

	for range 5 {
		_, err := q.QueryBatch(context.Background(), &irrd.BatchRequest{Backend: "ntt", Commands: []string{"!gas1"}})
		if !errors.Is(err, irrd.ErrInvalidSource) {
			t.Fatalf("err = %v, want ErrInvalidSource", err)
		}
	}

	if tripped.Load() != 0 {
		t.Fatalf("circuit breaker opened %d times on client ErrInvalidSource", tripped.Load())
	}

	// Verify Vary: Accept and Vary: Origin headers.
	st := newTestStack(t, func(c *config.Config) {
		c.Server.CORSAllowedOrigins = []string{"https://netbox.example.net"}
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/prefix-lists/cisco/AS20597", http.NoBody)
	rec := httptest.NewRecorder()
	st.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	vary := strings.Join(rec.Header().Values("Vary"), ", ")
	if !strings.Contains(vary, "Accept") || !strings.Contains(vary, "Origin") {
		t.Fatalf("Vary = %q, want both Accept and Origin", vary)
	}
}

func TestHardeningCoverageAdditions(t *testing.T) {

	t.Parallel()

	t.Run("get_convenience_route_rejects_name_injection", func(t *testing.T) {
		t.Parallel()

		st := newTestStack(t, nil)
		u := "/v1/prefix-lists/juniper/81.9.0.0%2F24?name=" + url.QueryEscape("bad{stanza}")
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, u, http.NoBody)
		rec := httptest.NewRecorder()
		st.handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET injection status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("client_ip_extractor_malformed_xff_and_duplicate_header", func(t *testing.T) {
		t.Parallel()

		xffExt := httpapi.NewClientIPExtractor("X-Forwarded-For", []string{"10.42.0.0/16"})
		rMalformed := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
		rMalformed.RemoteAddr = "10.42.1.5:12345"
		rMalformed.Header.Add("X-Forwarded-For", "1.2.3.4, bogus-hop, 10.42.2.9")
		if got := xffExt.Extract(rMalformed); got != "10.42.1.5" {
			t.Fatalf("malformed XFF Extract = %q, want peer 10.42.1.5", got)
		}

		cfExt := httpapi.NewClientIPExtractor("CF-Connecting-IP", []string{"10.42.0.0/16"})
		rDup := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody)
		rDup.RemoteAddr = "10.42.1.5:12345"
		rDup.Header.Add("CF-Connecting-IP", "1.2.3.4")
		rDup.Header.Add("CF-Connecting-IP", "5.6.7.8")
		if got := cfExt.Extract(rDup); got != "10.42.1.5" {
			t.Fatalf("duplicate CF-Connecting-IP Extract = %q, want peer 10.42.1.5", got)
		}
	})

	t.Run("rate_limit_runs_before_reading_malformed_body", func(t *testing.T) {
		t.Parallel()

		st := newTestStack(t, func(c *config.Config) {
			c.Limits.RateLimitRPMPerIP = 1
		})

		req1 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader("{bad json"))
		req1.RemoteAddr = "198.51.100.77:1111"
		rec1 := httptest.NewRecorder()
		st.handler.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusBadRequest {
			t.Fatalf("first malformed request status = %d, want 400", rec1.Code)
		}

		req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader("{bad json"))
		req2.RemoteAddr = "198.51.100.77:1111"
		rec2 := httptest.NewRecorder()
		st.handler.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusTooManyRequests {
			t.Fatalf("second malformed request status = %d, want 429 (pre-decode limit)", rec2.Code)
		}
	})

	t.Run("error_mapping_invalid_source_400_and_payload_output_limits_422", func(t *testing.T) {
		t.Parallel()

		makeStack := func(retErr error, rendErr error) http.Handler {
			cfg := config.Default()
			cfg.IRRd.DefaultBackend = "local"
			cfg.IRRd.Backends = map[string]string{"local": "127.0.0.1:43"}
			cfg.Limits.RateLimitRPMPerIP = 0
			cfg.Limits.NoCacheLimitRPMPerIP = 0

			exp := bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
				if retErr != nil {
					return nil, retErr
				}

				v4 := radix.NewIPv4Tree()
				v4.Insert(netip.MustParsePrefix("81.9.0.0/24"))
				return &bgpsieve.RawResult{V4: v4, ASNs: asn.NewSet(), IRRdQueries: 1}, nil
			})

			rend := bgpsieve.NewRenderer(format.DefaultRegistry())
			if rendErr != nil {
				rend = bgpsieve.RendererFunc(func(context.Context, io.Writer, *bgpsieve.Result, bgpsieve.Vendor, *format.Options) error {
					return rendErr
				})
			}

			return httpapi.NewHandler(&httpapi.ServerDeps{
				Config:        cfg,
				Version:       "test",
				Registry:      format.DefaultRegistry(),
				Expander:      exp,
				Transformer:   bgpsieve.DefaultTransformer(),
				Renderer:      rend,
				BackendStatus: httpapi.NewBackendStatusTracker([]string{"local"}),
			})
		}

		// ErrInvalidSource -> HTTP 400 on /v1/generate and BatchProblem{Status:400} on /v1/generate/batch.
		hInvSrc := makeStack(irrd.ErrInvalidSource, nil)
		recGen := httptest.NewRecorder()
		hInvSrc.ServeHTTP(recGen, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["AS20597"]}`)))
		if recGen.Code != http.StatusBadRequest {
			t.Fatalf("ErrInvalidSource single status = %d, want 400", recGen.Code)
		}

		recBatch := httptest.NewRecorder()
		hInvSrc.ServeHTTP(recBatch, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate/batch", strings.NewReader(`{"requests":[{"objects":["AS20597"]}]}`)))
		if recBatch.Code != http.StatusOK {
			t.Fatalf("batch status = %d, want 200", recBatch.Code)
		}

		var bResp httpapi.BatchResponse
		if err := json.Unmarshal(recBatch.Body.Bytes(), &bResp); err != nil {
			t.Fatalf("decode batch: %v", err)
		}

		if len(bResp.Results) != 1 || bResp.Results[0].Error == nil || bResp.Results[0].Error.Status != http.StatusBadRequest {
			t.Fatalf("batch ErrInvalidSource problem = %+v, want status 400", bResp.Results)
		}

		// ErrPayloadTooLarge -> HTTP 422 on single and batch.
		hPayload := makeStack(irrd.ErrPayloadTooLarge, nil)
		recP := httptest.NewRecorder()
		hPayload.ServeHTTP(recP, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["AS20597"]}`)))
		if recP.Code != http.StatusUnprocessableEntity {
			t.Fatalf("ErrPayloadTooLarge status = %d, want 422", recP.Code)
		}

		recPB := httptest.NewRecorder()
		hPayload.ServeHTTP(recPB, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate/batch", strings.NewReader(`{"requests":[{"objects":["AS20597"]}]}`)))
		var pbResp httpapi.BatchResponse
		_ = json.Unmarshal(recPB.Body.Bytes(), &pbResp)
		if len(pbResp.Results) != 1 || pbResp.Results[0].Error == nil || pbResp.Results[0].Error.Status != http.StatusUnprocessableEntity {
			t.Fatalf("batch ErrPayloadTooLarge problem = %+v, want 422", pbResp.Results)
		}

		// format.ErrOutputLimitExceeded -> HTTP 422.
		hOutLim := makeStack(nil, format.ErrOutputLimitExceeded)
		recOut := httptest.NewRecorder()
		hOutLim.ServeHTTP(recOut, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["81.9.0.0/24"]}`)))
		if recOut.Code != http.StatusUnprocessableEntity {
			t.Fatalf("ErrOutputLimitExceeded status = %d, want 422", recOut.Code)
		}
	})

	t.Run("unauthenticated_sequential_flag_ignored", func(t *testing.T) {
		t.Parallel()

		cfg := config.Default()
		cfg.IRRd.DefaultBackend = "local"
		cfg.IRRd.Backends = map[string]string{"local": "127.0.0.1:43"}
		cfg.Security.AdminToken = "top-secret"
		cfg.Limits.RateLimitRPMPerIP = 0
		cfg.Limits.NoCacheLimitRPMPerIP = 0

		var seenSeq atomic.Bool
		exp := bgpsieve.ExpanderFunc(func(_ context.Context, req *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			seenSeq.Store(req.Sequential)
			v4 := radix.NewIPv4Tree()
			v4.Insert(netip.MustParsePrefix("81.9.0.0/24"))
			return &bgpsieve.RawResult{V4: v4, ASNs: asn.NewSet(), IRRdQueries: 1}, nil
		})

		h := httpapi.NewHandler(&httpapi.ServerDeps{
			Config:        cfg,
			Version:       "test",
			Registry:      format.DefaultRegistry(),
			Expander:      exp,
			Transformer:   bgpsieve.DefaultTransformer(),
			Renderer:      bgpsieve.NewRenderer(format.DefaultRegistry()),
			BackendStatus: httpapi.NewBackendStatusTracker([]string{"local"}),
		})

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["81.9.0.0/24"],"sequential":true}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}

		if seenSeq.Load() {
			t.Fatal("unauthenticated request enabled ExpandRequest.Sequential")
		}
	})

	t.Run("render_byte_caps_single_batch_and_plaintext", func(t *testing.T) {
		t.Parallel()

		cfg := config.Default()
		cfg.IRRd.DefaultBackend = "local"
		cfg.IRRd.Backends = map[string]string{"local": "127.0.0.1:43"}
		cfg.Limits.RateLimitRPMPerIP = 0
		cfg.Limits.NoCacheLimitRPMPerIP = 0
		cfg.Limits.MaxBatchUnauth = 5

		exp := bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			v4 := radix.NewIPv4Tree()
			v4.Insert(netip.MustParsePrefix("81.9.0.0/24"))
			return &bgpsieve.RawResult{V4: v4, ASNs: asn.NewSet()}, nil
		})

		var renderMiB atomic.Int32
		oneMiB := bytes.Repeat([]byte("A"), 1<<20)
		rend := bgpsieve.RendererFunc(func(_ context.Context, w io.Writer, _ *bgpsieve.Result, _ bgpsieve.Vendor, _ *format.Options) error {
			chunks := int(renderMiB.Load())
			for range chunks {
				if _, err := w.Write(oneMiB); err != nil {
					return err
				}
			}

			return nil
		})

		h := httpapi.NewHandler(&httpapi.ServerDeps{
			Config:        cfg,
			Version:       "test",
			Registry:      format.DefaultRegistry(),
			Expander:      exp,
			Transformer:   bgpsieve.DefaultTransformer(),
			Renderer:      rend,
			BackendStatus: httpapi.NewBackendStatusTracker([]string{"local"}),
		})

		// 1. Single JSON render > 16 MiB fails with 422.
		renderMiB.Store(17)
		recSingle := httptest.NewRecorder()
		h.ServeHTTP(recSingle, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["81.9.0.0/24"]}`)))
		if recSingle.Code != http.StatusUnprocessableEntity {
			t.Fatalf("oversized single JSON render status = %d, want 422", recSingle.Code)
		}

		// 2. Batch of 4 x 5 MiB (20 MiB > 16 MiB aggregate cap) rejects excess item(s) with 422.
		renderMiB.Store(5)
		batchBody := `{"requests":[{"objects":["81.9.0.0/24"]},{"objects":["81.9.0.0/24"]},{"objects":["81.9.0.0/24"]},{"objects":["81.9.0.0/24"]}]}`
		recBatch := httptest.NewRecorder()
		h.ServeHTTP(recBatch, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate/batch", strings.NewReader(batchBody)))
		if recBatch.Code != http.StatusOK {
			t.Fatalf("batch status = %d, want 200", recBatch.Code)
		}

		var bResp httpapi.BatchResponse
		if err := json.Unmarshal(recBatch.Body.Bytes(), &bResp); err != nil {
			t.Fatalf("decode batch: %v", err)
		}

		limitErrors := 0
		for _, r := range bResp.Results {
			if r.Error != nil && r.Error.Status == http.StatusUnprocessableEntity {
				limitErrors++
			}
		}

		if limitErrors == 0 {
			t.Fatalf("expected at least 1 batch item to hit aggregate 16 MiB byte budget, got 0 errors")
		}

		// 3. text/plain stream stops at 64 MiB instead of writing 65 MiB, and
		// aborts rather than ending the 200 body early.
		renderMiB.Store(65)
		reqText := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/generate", strings.NewReader(`{"objects":["81.9.0.0/24"]}`))
		reqText.Header.Set("Accept", "text/plain")
		recText := httptest.NewRecorder()
		if !serveAllowingAbort(h, recText, reqText) {
			t.Fatal("text/plain over the 64 MiB limit finished the response, want it aborted")
		}

		if recText.Body.Len() > 64<<20 {
			t.Fatalf("text/plain streamed %d bytes, exceeds 64 MiB limit", recText.Body.Len())
		}
	})

	t.Run("cache_key_max_range_static_skip_leader_cancel_race_and_stale_allowlist", func(t *testing.T) {
		t.Parallel()

		base := &bgpsieve.ExpandRequest{
			Backend:                  "ntt",
			AddressFamily:            bgpsieve.IPv4,
			Objects:                  []string{"81.9.0.0/24^25-26"},
			MaxExpandedRangePrefixes: 8,
		}

		rangeCopy := *base
		rangeCopy.MaxExpandedRangePrefixes = 16
		if httpapi.CacheKey(base) == httpapi.CacheKey(&rangeCopy) {
			t.Fatal("CacheKey must partition by MaxExpandedRangePrefixes")
		}

		// Zero-IRRd static expansion must not populate MemoryCache.
		mc := httpapi.NewMemoryCache(32, 10*time.Minute, 20*time.Minute)
		expStatic := httpapi.MiddlewareExpanderCache(mc, &httpapi.CacheMiddlewareOptions{
			TTL:      10 * time.Minute,
			StaleTTL: 20 * time.Minute,
		})(bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			return &bgpsieve.RawResult{V4: radix.NewIPv4Tree(), IRRdQueries: 0}, nil
		}))

		if _, err := expStatic.Expand(context.Background(), base); err != nil {
			t.Fatalf("static expand: %v", err)
		}

		if mc.Stats().Entries != 0 {
			t.Fatalf("MemoryCache cached %d zero-IRRd static entries, want 0", mc.Stats().Entries)
		}

		// Leader-cancel during L2 stale lookup must have zero data races under -race.
		l1 := httpapi.NewMemoryCache(32, 10*time.Millisecond, 10*time.Minute)
		l2Entered := make(chan struct{})
		l2Release := make(chan struct{})
		slowL2 := &mockRawCache{
			getFn: func(context.Context, string) (*httpapi.CachedExpansion, bool) {
				close(l2Entered)
				<-l2Release
				return &httpapi.CachedExpansion{
					Raw:        &bgpsieve.RawResult{V4: radix.NewIPv4Tree(), IRRdQueries: 1},
					ExpiresAt:  time.Now().Add(-time.Minute),
					StaleUntil: time.Now().Add(time.Minute),
				}, true
			},
		}

		lc := httpapi.NewLayeredCache(l1, slowL2)
		expRace := httpapi.MiddlewareExpanderCache(lc, &httpapi.CacheMiddlewareOptions{
			TTL:      10 * time.Minute,
			StaleTTL: 20 * time.Minute,
		})(bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			return &bgpsieve.RawResult{V4: radix.NewIPv4Tree(), IRRdQueries: 1}, nil
		}))

		ctxLeader, cancelLeader := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := expRace.Expand(ctxLeader, &bgpsieve.ExpandRequest{Backend: "ntt", Objects: []string{"AS20597"}})
			errCh <- err
		}()

		<-l2Entered
		cancelLeader()
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("leader err = %v, want context.Canceled", err)
		}

		close(l2Release)
		time.Sleep(20 * time.Millisecond)

		// Additional deterministic errors must not be swallowed by stale fallback.
		mcStale := httpapi.NewMemoryCache(8, time.Second, time.Hour)
		reqKey := &bgpsieve.ExpandRequest{Backend: "ntt", Objects: []string{"AS-ERR"}}
		mcStale.Set(context.Background(), httpapi.CacheKey(reqKey), &httpapi.CachedExpansion{
			Raw:        &bgpsieve.RawResult{V4: radix.NewIPv4Tree(), IRRdQueries: 1},
			ExpiresAt:  time.Now().Add(-time.Minute),
			StaleUntil: time.Now().Add(time.Hour),
		})

		for _, detErr := range []error{
			expander.ErrInvalidQuery,
			expander.ErrInvalidObject,
			radix.ErrRangeTooLarge,
			irrd.ErrInvalidCommand,
			irrd.ErrPayloadTooLarge,
			httpapi.ErrLimitExceeded,
		} {
			eMW := httpapi.MiddlewareExpanderCache(mcStale, &httpapi.CacheMiddlewareOptions{
				TTL:      time.Second,
				StaleTTL: time.Hour,
			})(bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
				return nil, detErr
			}))

			if _, err := eMW.Expand(context.Background(), reqKey); !errors.Is(err, detErr) {
				t.Fatalf("err = %v, want %v (must not serve stale)", err, detErr)
			}
		}
	})

	t.Run("l2_singleflight_coalescing_and_async_set", func(t *testing.T) {
		t.Parallel()

		l1 := httpapi.NewMemoryCache(32, 10*time.Minute, 20*time.Minute)
		var l2Gets atomic.Int32
		var l2Sets atomic.Int32
		l2GetEntered := make(chan struct{})
		l2GetRelease := make(chan struct{})
		var getOnce sync.Once
		l2SetStarted := make(chan struct{})
		l2SetRelease := make(chan struct{})

		mockL2 := &mockRawCache{
			getFn: func(context.Context, string) (*httpapi.CachedExpansion, bool) {
				l2Gets.Add(1)
				getOnce.Do(func() {
					close(l2GetEntered)
				})

				<-l2GetRelease
				v4 := radix.NewIPv4Tree()
				v4.Insert(netip.MustParsePrefix("81.9.0.0/24"))
				return &httpapi.CachedExpansion{
					Raw:        &bgpsieve.RawResult{V4: v4, ASNs: asn.NewSet(), IRRdQueries: 1},
					Revision:   "rev-l2",
					ExpiresAt:  time.Now().Add(10 * time.Minute),
					StaleUntil: time.Now().Add(20 * time.Minute),
				}, true
			},
			setFn: func(context.Context, string, *httpapi.CachedExpansion) {
				l2Sets.Add(1)
				close(l2SetStarted)
				<-l2SetRelease
			},
		}

		lc := httpapi.NewLayeredCache(l1, mockL2)
		exp := httpapi.MiddlewareExpanderCache(lc, &httpapi.CacheMiddlewareOptions{
			TTL:      10 * time.Minute,
			StaleTTL: 20 * time.Minute,
		})(bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
			t.Fatal("upstream must not be called when L2 hits")
			return nil, errors.New("unexpected upstream call")
		}))

		req := &bgpsieve.ExpandRequest{Backend: "ntt", Objects: []string{"AS20597"}}
		const callers = 8
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() {
				if _, err := exp.Expand(context.Background(), req); err != nil {
					t.Errorf("L2 coalesced Expand failed: %v", err)
				}
			})
		}

		<-l2GetEntered
		time.Sleep(25 * time.Millisecond)
		close(l2GetRelease)
		wg.Wait()

		if got := l2Gets.Load(); got != 1 {
			t.Fatalf("L2 Get calls = %d, want 1 (must coalesce behind singleflight)", got)
		}

		// Verify LayeredCache.Set returns immediately without blocking on slow L2 upload.
		done := make(chan struct{})
		go func() {
			lc.Set(context.Background(), "async-key", &httpapi.CachedExpansion{Raw: &bgpsieve.RawResult{V4: radix.NewIPv4Tree(), IRRdQueries: 1}})
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
			t.Fatal("LayeredCache.Set blocked on slow L2 backend")
		}

		<-l2SetStarted
		close(l2SetRelease)
		lc.WaitL2()
		if l2Sets.Load() != 1 {
			t.Fatalf("L2 Set calls = %d, want 1", l2Sets.Load())
		}
	})

	t.Run("memory_cache_defaults_to_128mib_budget_and_batch_worker_cancelled_ctx", func(t *testing.T) {
		t.Parallel()

		if got := httpapi.NewMemoryCache(100, time.Minute, 2*time.Minute).MaxBytes(); got != 128<<20 {
			t.Fatalf("default MaxBytes() = %d, want %d", got, 128<<20)
		}

		cfg := config.Default()
		cfg.IRRd.DefaultBackend = "local"
		cfg.IRRd.Backends = map[string]string{"local": "127.0.0.1:43"}
		cfg.Limits.RateLimitRPMPerIP = 0
		cfg.Limits.NoCacheLimitRPMPerIP = 0

		var calls atomic.Int32
		h := httpapi.NewHandler(&httpapi.ServerDeps{
			Config:  cfg,
			Version: "test",
			Expander: bgpsieve.ExpanderFunc(func(context.Context, *bgpsieve.ExpandRequest) (*bgpsieve.RawResult, error) {
				calls.Add(1)
				return nil, errors.New("should not call upstream")
			}),
			BackendStatus: httpapi.NewBackendStatusTracker([]string{"local"}),
		})

		ctxCancel, cancel := context.WithCancel(context.Background())
		cancel()
		body := `{"requests":[{"objects":["AS20597"]},{"objects":["AS20597"]},{"objects":["AS20597"]},{"objects":["AS20597"]}]}`
		req := httptest.NewRequestWithContext(ctxCancel, http.MethodPost, "/v1/generate/batch", strings.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		time.Sleep(15 * time.Millisecond)
		if got := calls.Load(); got != 0 {
			t.Fatalf("cancelled batch called upstream %d times, want 0", got)
		}
	})
}

type mockRawCache struct {
	getFn func(context.Context, string) (*httpapi.CachedExpansion, bool)
	setFn func(context.Context, string, *httpapi.CachedExpansion)
}

func (m *mockRawCache) Get(ctx context.Context, key string) (*httpapi.CachedExpansion, bool) {

	if m.getFn != nil {
		return m.getFn(ctx, key)
	}

	return nil, false
}

func (m *mockRawCache) Set(ctx context.Context, key string, val *httpapi.CachedExpansion) {

	if m.setFn != nil {
		m.setFn(ctx, key, val)
	}
}
