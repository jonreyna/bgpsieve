package httpapi_test

import (
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/internal/httpapi"
)

func TestPerIPLimiterTakeN(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name       string
		stdRPM     int
		noCacheRPM int
		noCache    bool
		spend      int
		n          int
		wantOK     bool
		wantMin    time.Duration
		wantMax    time.Duration
	}{
		{name: "within_burst", stdRPM: 6, n: 1, wantOK: true},
		{name: "disabled_limits_allow", n: 100, wantOK: true},
		{name: "std_empty_waits_one_token", stdRPM: 6, spend: 6, n: 1, wantMin: 9 * time.Second, wantMax: 10 * time.Second},
		{name: "std_empty_waits_for_n_tokens", stdRPM: 6, spend: 6, n: 2, wantMin: 19 * time.Second, wantMax: 20 * time.Second},
		{name: "one_rpm_waits_a_minute", stdRPM: 1, spend: 1, n: 1, wantMin: 59 * time.Second, wantMax: time.Minute},
		{name: "nocache_bucket_sets_wait", stdRPM: 60, noCacheRPM: 1, noCache: true, spend: 1, n: 1, wantMin: 59 * time.Second, wantMax: time.Minute},
		{name: "over_burst_reports_a_minute", stdRPM: 6, n: 7, wantMin: time.Minute, wantMax: time.Minute},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			lim := httpapi.NewIPRateLimit(test.stdRPM, test.noCacheRPM, 10)
			const clientIP = "198.51.100.7"
			if test.spend > 0 {
				if _, ok := lim.TakeN(clientIP, test.noCache, test.spend); !ok {
					t.Fatalf("TakeN(%d) to empty the bucket was rejected", test.spend)
				}
			}

			wait, ok := lim.TakeN(clientIP, test.noCache, test.n)
			if ok != test.wantOK {
				t.Fatalf("TakeN ok = %v, want %v (wait %v)", ok, test.wantOK, wait)
			}

			if wait < test.wantMin || wait > test.wantMax {
				t.Fatalf("TakeN wait = %v, want between %v and %v", wait, test.wantMin, test.wantMax)
			}
		})
	}
}

func TestPerIPLimiterTakeNRejectionKeepsTokens(t *testing.T) {

	t.Parallel()

	// One scenario: a rejected TakeN must hand back what it reserved, so the
	// standard bucket still holds both tokens after the no-cache bucket says no.
	lim := httpapi.NewIPRateLimit(2, 1, 10)
	if _, ok := lim.TakeN("198.51.100.8", true, 2); ok {
		t.Fatal("TakeN(2) with a no-cache burst of 1 was allowed")
	}

	if _, ok := lim.TakeN("198.51.100.8", false, 2); !ok {
		t.Fatal("standard tokens leaked by the rejected TakeN")
	}
}

func TestAggregateIPv6Allowance(t *testing.T) {
	t.Parallel()
	limiter := httpapi.NewIPRateLimit(1, 1, 2)
	for _, ip := range []string{"2001:db8:1:1::1", "2001:db8:1:2::1", "2001:db8:1:3::1", "2001:db8:1:4::1"} {
		if !limiter.Allow(ip, false) {
			t.Fatal(ip)
		}
	}
	if limiter.Allow("2001:db8:1:5::1", false) {
		t.Fatal("rotation evaded shared /48 allowance")
	}
	if !limiter.Allow("2001:db8:2::1", false) {
		t.Fatal("unrelated network blocked")
	}
}
