#!/usr/bin/env bash
set -euo pipefail

# Full-stack Docker Compose E2E verification for bgpsieved + Prometheus + Jaeger.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

cleanup() {
  docker compose -f docker-compose.test.yml down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker compose -f docker-compose.test.yml up -d --build

echo "Waiting for bgpsieved readiness..."
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:18080/readyz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

curl -fsS http://127.0.0.1:18080/healthz | grep -q '"status":"ok"'
curl -fsS http://127.0.0.1:18080/v1/info | grep -q 'Alexandre Snarskii'
curl -fsS http://127.0.0.1:18080/v1/status | grep -q '"status":"healthy"'

TRACE_ID="4bf92f3577b34da6a3ce929d0e0e4736"
curl -fsS -X POST http://127.0.0.1:18080/v1/generate \
  -H "Content-Type: application/json" \
  -H "Accept: text/plain" \
  -H "traceparent: 00-${TRACE_ID}-00f067aa0ba902b7-01" \
  -d '{"vendor":"juniper","generation":"eacl","name":"e2e/test","objects":["81.9.0.0/24","81.9.1.0/24"],"aggregate":true}' \
  | grep -q 'route-filter 81.9.0.0/23 prefix-length-range /24-/24;'

echo "Verifying Prometheus metric scrape..."
for _ in $(seq 1 15); do
  if curl -fsS 'http://127.0.0.1:19091/api/v1/query?query=bgpsieve_requests_total' | grep -q '"status":"success"'; then
    break
  fi
  sleep 1
done

curl -fsS http://127.0.0.1:19090/metrics | grep -q 'bgpsieve_requests_total'

echo "Verifying Jaeger OTLP trace ingestion..."
for _ in $(seq 1 15); do
  if curl -fsS "http://127.0.0.1:16686/api/traces/${TRACE_ID}" | grep -q 'bgpsieved'; then
    echo "E2E stack verification succeeded."
    exit 0
  fi
  sleep 1
done

echo "ERROR: Jaeger did not ingest trace ${TRACE_ID} in time." >&2
exit 1
