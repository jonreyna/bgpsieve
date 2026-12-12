#!/usr/bin/env bash
set -euo pipefail

# Full-stack Docker Compose E2E verification for bgpsieved + Prometheus + Jaeger.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

trap 'docker compose -f docker-compose.test.yml down -v --remove-orphans >/dev/null 2>&1 || true' EXIT

# Buffer the response before grepping so grep -q does not close the pipe early
# and trigger curl exit code 23 under pipefail.
curl_contains() {
  local pattern="$1"
  shift
  local body
  body="$(curl -fsS "$@")" || return $?
  grep -Fq -- "${pattern}" <<<"${body}"
}

BGPSIEVE_E2E_ADMIN_TOKEN="$(openssl rand -hex 32)"
export BGPSIEVE_E2E_ADMIN_TOKEN
docker compose -f docker-compose.test.yml up -d --build

echo "Waiting for bgpsieved readiness..."
READY=0
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:18080/readyz >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done

if [[ "${READY}" -ne 1 ]]; then
  echo "ERROR: bgpsieved did not become ready in time." >&2
  exit 1
fi

curl_contains '"status":"ok"' http://127.0.0.1:18080/healthz
curl_contains 'Alexandre Snarskii' http://127.0.0.1:18080/v1/info
curl_contains '"status":"healthy"' http://127.0.0.1:18080/v1/status

TRACE_ID="4bf92f3577b34da6a3ce929d0e0e4736"
curl_contains 'route-filter 81.9.0.0/23 prefix-length-range /24-/24;' \
  -X POST http://127.0.0.1:18080/v1/generate \
  -H "Content-Type: application/json" \
  -H "Accept: text/plain" \
  -H "traceparent: 00-${TRACE_ID}-00f067aa0ba902b7-01" \
  -d '{"vendor":"juniper","generation":"eacl","name":"e2e/test","objects":["81.9.0.0/24","81.9.1.0/24"],"aggregate":true}'

echo "Verifying Prometheus metric scrape..."
PROM_OK=0
for _ in $(seq 1 20); do
  if curl_contains '"__name__":"bgpsieve_requests_total"' \
    'http://127.0.0.1:19091/api/v1/query?query=bgpsieve_requests_total'; then
    PROM_OK=1
    break
  fi
  sleep 1
done

if [[ "${PROM_OK}" -ne 1 ]]; then
  echo "ERROR: Prometheus did not scrape bgpsieve_requests_total in time." >&2
  exit 1
fi

curl_contains 'bgpsieve_requests_total' http://127.0.0.1:19090/metrics

echo "Verifying Jaeger OTLP trace ingestion..."
for _ in $(seq 1 15); do
  if curl_contains 'bgpsieved' "http://127.0.0.1:16686/api/traces/${TRACE_ID}"; then
    echo "E2E stack verification succeeded."
    exit 0
  fi
  sleep 1
done

echo "ERROR: Jaeger did not ingest trace ${TRACE_ID} in time." >&2
exit 1
