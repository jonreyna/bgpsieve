package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expander"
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

		// A fresh limiter with std disabled confirms AllowN atomic rollback works when noCache denies.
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
			return &bgpsieve.RawResult{V4: radix.NewTree(false), ASNs: asn.NewSet()}, nil
		}))

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := exp.Expand(ctx, &bgpsieve.ExpandRequest{Objects: []string{"AS20597"}}); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}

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

			return &bgpsieve.RawResult{V4: radix.NewTree(false), ASNs: asn.NewSet()}, nil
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
