package httpapi_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/expander"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/radix"
)

func TestRawSnapshotV2OriginsRoundTripAndV1Rejection(t *testing.T) {

	t.Parallel()

	v4 := radix.NewIPv4Tree()
	p1 := netip.MustParsePrefix("192.0.2.0/24")
	p2 := netip.MustParsePrefix("198.51.100.0/24")
	v4.Insert(p1)
	v4.Insert(p2)

	origins := expander.NewOriginIndex()
	origins.AddOrigin(p1, 100, "RIPE")
	origins.AddOrigin(p1, 200, "RADB")
	origins.MarkUnknown(p2, expander.OriginSourceStatic)

	asns := asn.NewSet()
	asns.Add(100)
	asns.Add(200)

	now := time.Now().UTC().Truncate(time.Second)
	cached := &httpapi.CachedExpansion{
		Raw: &bgpsieve.RawResult{
			V4:      v4,
			ASNs:    asns,
			Origins: origins,
		},
		StoredAt:   now,
		ExpiresAt:  now.Add(time.Minute),
		StaleUntil: now.Add(5 * time.Minute),
		Backend:    "ntt",
		Objects:    []string{"AS-DEMO"},
	}

	snap := httpapi.SnapshotFromCached(cached)
	if snap.Version != 2 {
		t.Fatalf("Snapshot version = %d, want 2", snap.Version)
	}

	blob, err := snap.MarshalGzip()
	if err != nil {
		t.Fatalf("MarshalGzip: %v", err)
	}

	decoded, err := httpapi.UnmarshalGzipSnapshot(blob, 0)
	if err != nil {
		t.Fatalf("UnmarshalGzipSnapshot: %v", err)
	}

	restored := decoded.ToCachedExpansion()
	info1, ok := restored.Raw.Origins.Lookup(p1)
	if !ok || info1.Unknown || !slices.Equal(info1.ASNs, []asn.ASN{100, 200}) {
		t.Fatalf("restored p1 origins = %+v (ok=%v), want AS100,AS200", info1, ok)
	}

	info2, ok := restored.Raw.Origins.Lookup(p2)
	if !ok || !info2.Unknown || len(info2.ASNs) != 0 {
		t.Fatalf("restored p2 origins = %+v (ok=%v), want unknown", info2, ok)
	}

	// Legacy v1 snapshot without origin index must be rejected cleanly.
	v1Payload, err := json.Marshal(map[string]any{
		"version": 1,
		"backend": "ntt",
		"has_v4":  true,
		"v4":      []string{"192.0.2.0/24"},
	})
	if err != nil {
		t.Fatalf("marshal v1: %v", err)
	}

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write(v1Payload)
	_ = gz.Close()

	if _, err := httpapi.UnmarshalGzipSnapshot(gzBuf.Bytes(), 0); err == nil {
		t.Fatal("expected legacy v1 snapshot to be rejected by v2 cache loader")
	}
}
