//go:build linux && scale

package httpapi_test

import (
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/internal/config"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
)

// TestFullExport runs in a dedicated process. VmHWM is cumulative for the
// process, including both snapshots and generation during the second load.
func TestFullExport(t *testing.T) {
	t.Parallel()
	path := os.Getenv("BGPSIEVE_EXPORT")
	if path == "" {
		t.Fatal("set BGPSIEVE_EXPORT to a full validator export")
	}
	cfg := &config.RPKI{VRPsPath: path, MaxBytes: 768 << 20, MaxAge: 24 * time.Hour}
	store := httpapi.NewRPKIStore(cfg, nil)
	measureRefresh(t, store, "initial")
	old, _, err := store.Table()
	if err != nil {
		t.Fatal(err)
	}
	generate := bgpsieve.NewGenerator(bgpsieve.NewExpander(nil), nil, nil, nil)
	req := &bgpsieve.Request{
		Vendor: bgpsieve.VendorCisco, Generation: bgpsieve.GenPrefixList, AddressFamily: bgpsieve.IPv4,
		Objects: []string{"1.0.0.0/24", "192.0.2.0/24"}, RPKITable: old, RPKIDropInvalid: true,
	}
	if _, err := generate.Generate(t.Context(), req, io.Discard); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		count := 0
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				done <- count
				return
			case <-ticker.C:
				if _, err := generate.Generate(t.Context(), req, io.Discard); err != nil {
					t.Error(err)
					done <- count
					return
				}
				count++
			}
		}
	}()
	defer func() {
		close(stop)
		count := <-done
		t.Logf("concurrent generations=%d", count)
		if count == 0 {
			t.Error("no concurrent generation")
		}
	}()
	measureRefresh(t, store, "refresh")
	runtime.KeepAlive(old)
}

func measureRefresh(t *testing.T, store *httpapi.RPKIStore, phase string) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	if err := store.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(status), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			t.Logf("%s records=%d elapsed=%s allocations=%d allocated=%d %s", phase, store.Status().VRPCount, elapsed, after.Mallocs-before.Mallocs, after.TotalAlloc-before.TotalAlloc, line)
			return
		}
	}
	t.Fatal("missing peak memory reading")
}
