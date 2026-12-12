//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func reserveLocalPort(t *testing.T) string {

	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}

	addr := listener.Addr().String()
	_ = listener.Close()
	return addr
}

func TestHTTPDaemonBinaryHermeticIntegration(t *testing.T) {

	t.Parallel()

	binPath := filepath.Join(t.TempDir(), "bgpsieved")
	build := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, "../../cmd/bgpsieved")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/bgpsieved: %v\n%s", err, string(out))
	}

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })
	srv.SetFixture("", "!iAS-ELTEL,1", "AS20597")
	srv.SetFixture("", "!gas20597", "81.9.0.0/24", "81.9.1.0/24")

	// In-process OTLP/HTTP collector verifying real trace export on shutdown.
	var otlpBatches atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		otlpBatches.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	t.Cleanup(collector.Close)

	listenAddr := reserveLocalPort(t)
	metricsAddr := reserveLocalPort(t)

	isolatedCfg := filepath.Join(t.TempDir(), "bgpsieved.yaml")
	if writeErr := os.WriteFile(isolatedCfg, []byte("{}\n"), 0o600); writeErr != nil {
		t.Fatalf("write isolated config: %v", writeErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath,
		"--config", isolatedCfg,
		"--listen", listenAddr,
		"--metrics-listen", metricsAddr,
		"--backend", "local="+srv.Addr(),
		"--default-backend", "local",
		"--log-level", "info",
		"--log-format", "json",
		"--public-polite-mode=false",
	)

	cmd.Env = append(scrubDaemonEnv(os.Environ()),
		"BGPSIEVE_ADMIN_TOKEN=fixture-for-administrative-tests-only",
		"OTEL_EXPORTER_OTLP_ENDPOINT="+collector.URL+"/v1/traces",
	)

	var daemonLogs bytes.Buffer
	cmd.Stderr = &daemonLogs

	if startErr := cmd.Start(); startErr != nil {
		t.Fatalf("start bgpsieved: %v", startErr)
	}

	waited := false
	t.Cleanup(func() {

		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	client := &http.Client{Timeout: 5 * time.Second}
	baseURL := "http://" + listenAddr
	metricsURL := "http://" + metricsAddr

	// Wait for /readyz.
	ready := false
	for range 50 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/readyz", http.NoBody)
		resp, reqErr := client.Do(req)
		if reqErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}

		time.Sleep(50 * time.Millisecond)
	}

	if !ready {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		waited = true
		t.Fatalf("bgpsieved never became ready; logs:\n%s", daemonLogs.String())
	}

	// 1. /healthz, /v1/info, /v1/status.
	for _, test := range []struct {
		url  string
		want string
	}{
		{baseURL + "/healthz", `"status":"ok"`},
		{baseURL + "/v1/info", "Alexandre Snarskii"},
		{baseURL + "/v1/status", `"status":"healthy"`},
	} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, test.url, http.NoBody)
		resp, reqErr := client.Do(req)
		if reqErr != nil {
			t.Fatalf("GET %s: %v", test.url, reqErr)
		}

		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), test.want) {
			t.Fatalf("GET %s: status=%d body=%s", test.url, resp.StatusCode, string(body))
		}
	}

	// 2. POST /v1/generate (text/plain streaming + ETag + 412 Precondition Failed).
	genPayload := `{"vendor":"juniper","generation":"eacl","name":"eltel/spec","objects":["AS-ELTEL"],"aggregate":true}`
	req1, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/generate", strings.NewReader(genPayload))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Accept", "text/plain")
	req1.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("POST /v1/generate: %v", err)
	}

	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	etag := resp1.Header.Get("ETag")
	if resp1.StatusCode != http.StatusOK || resp1.Header.Get("X-Cache") != "MISS" || etag == "" || !strings.Contains(string(body1), "route-filter 81.9.0.0/23 prefix-length-range /24-/24;") {
		t.Fatalf("first generate failed: code=%d cache=%q etag=%q body=%s", resp1.StatusCode, resp1.Header.Get("X-Cache"), etag, string(body1))
	}

	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/generate", strings.NewReader(genPayload))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Accept", "text/plain")
	req2.Header.Set("If-None-Match", etag)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("second POST /v1/generate (412): %v", err)
	}

	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusPreconditionFailed || resp2.Header.Get("X-Cache") != "HIT" {
		t.Fatalf("412 check failed: code=%d cache=%q", resp2.StatusCode, resp2.Header.Get("X-Cache"))
	}

	// 3. Internal /metrics exposes bgpsieve_requests_total & bgpsieve_irrd_queries_total.
	mReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL+"/metrics", http.NoBody)
	mResp, err := client.Do(mReq)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}

	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || !strings.Contains(string(mBody), "bgpsieve_requests_total") || !strings.Contains(string(mBody), "bgpsieve_irrd_queries_total") {
		t.Fatalf("/metrics missing expected series: code=%d", mResp.StatusCode)
	}

	// 4. Internal PUT /admin/log-level updates slog level dynamically.
	lvlReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, metricsURL+"/admin/log-level", strings.NewReader(`{"level":"debug"}`))
	lvlReq.Header.Set("Authorization", "Bearer fixture-for-administrative-tests-only")
	lvlResp, err := client.Do(lvlReq)
	if err != nil {
		t.Fatalf("PUT /admin/log-level: %v", err)
	}

	var lvlOut map[string]string
	_ = json.NewDecoder(lvlResp.Body).Decode(&lvlOut)
	_ = lvlResp.Body.Close()
	if lvlResp.StatusCode != http.StatusOK || lvlOut["level"] != "debug" {
		t.Fatalf("PUT /admin/log-level failed: code=%d out=%v", lvlResp.StatusCode, lvlOut)
	}

	// 5. Graceful SIGTERM shutdown + OTLP trace batch delivery verification.
	if sigErr := cmd.Process.Signal(syscall.SIGTERM); sigErr != nil {
		t.Fatalf("send SIGTERM: %v", sigErr)
	}

	waitErr := cmd.Wait()
	waited = true
	if waitErr != nil {
		t.Fatalf("bgpsieved exited with error after SIGTERM: %v\nlogs:\n%s", waitErr, daemonLogs.String())
	}

	if otlpBatches.Load() == 0 {
		t.Fatal("expected OTLP collector to receive exported traces from bgpsieved")
	}

	if !strings.Contains(daemonLogs.String(), `"msg":"server stopped"`) {
		t.Fatalf("expected graceful stop log, got:\n%s", daemonLogs.String())
	}
}

func scrubDaemonEnv(env []string) []string {

	out := make([]string, 0, len(env))
	for _, kvVal := range env {
		key, _, _ := strings.Cut(kvVal, "=")
		if strings.HasPrefix(key, "BGPSIEVE_") ||
			strings.HasPrefix(key, "OTEL_") ||
			key == "XDG_CONFIG_HOME" ||
			key == "PORT" {
			continue
		}

		out = append(out, kvVal)
	}

	return out
}
