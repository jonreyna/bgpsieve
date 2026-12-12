# bgpsieved — Production HTTP Service

`bgpsieved` exposes `bgpsieve` as a stateless, horizontally scalable HTTP service built on Go kit (`endpoint`, `transport/http`, `metrics/prometheus`), structured `log/slog`, native OpenTelemetry tracing (`otelhttp` + `otel/trace`), an optional zero-build embedded Web UI, and multi-tier raw-expansion caching.

## Go kit Request Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor Client as API Client / Automation
    participant OTelHTTP as otelhttp + kit/transport/http
    participant EP as Go kit endpoint.Chain (OTel, Per-IP RateLimit)
    participant ExpMW as MiddlewareExpander (Debug Log, Cache/Exp Metrics, OTel, Caching)
    participant Core as expander.Engine + Transformer + Renderer
    participant IRRdMW as irrd.MiddlewareQuerier (OTel, Metrics, Polite, Debug Log)
    participant IRRd as irrd.Pool -> IRRd Server (:43)

    Client->>OTelHTTP: POST /v1/generate (traceparent, Accept, If-None-Match)
    OTelHTTP->>EP: Acquire shared semaphore + decode + extract trusted client IP
    EP->>EP: Start endpoint span + check per-IP LRU rate limit
    EP->>ExpMW: Expand(ctx, ExpandRequest)
    alt Fresh RawCache hit (in-memory LRU)
        ExpMW-->>EP: Immutable *RawResult + Revision (X-Cache: HIT)
    else Cache miss / no-cache bypass
        ExpMW->>Core: Detached singleflight.DoChan (context.WithoutCancel + UpstreamTimeout)
        Core->>IRRdMW: QueryBatch(ctx, BatchRequest)
        IRRdMW->>IRRd: Polite token-bucket + circuit breaker + pooled TCP :43
        IRRd-->>ExpMW: Raw prefixes/ASNs stored in RawCache
        ExpMW-->>EP: *RawResult (X-Cache: MISS or STALE on upstream failure)
    end
    EP->>Core: Transform, check missing inputs, enforce render limits
    alt If-None-Match matches ETag after successful generation
        EP-->>OTelHTTP: 304 for GET or HEAD, 412 for POST
    else Return body
        OTelHTTP->>Core: Stream via pooled 32 KiB bufio.Writer (text/plain) or JSON envelope
    end
    OTelHTTP-->>Client: Response + ETag + X-Cache + finalize RED metrics & wide Info log
```

## Configuration Discovery & Precedence

`bgpsieved` merges configuration in strict precedence order (lowest to highest):

1. Compiled-in safe defaults (zero-config container startup).
2. Discovered YAML/JSON file (strict `KnownFields(true)` — unknown keys fail fast):
   - `--config <path>` (fail fast if missing)
   - `BGPSIEVE_CONFIG=<path>` (fail fast if missing)
   - `./bgpsieved.yaml`, `./bgpsieved.yml`
   - `$XDG_CONFIG_HOME/bgpsieve/bgpsieved.yaml` (or `~/.config/bgpsieve/bgpsieved.{yaml,yml}`)
   - `/etc/bgpsieve/bgpsieved.{yaml,yml}`
3. Environment variables (`BGPSIEVE_*`, plus `$PORT` when `BGPSIEVE_LISTEN` is unset, as container platforms set it).
4. Explicit CLI flags (`--listen`, `--metrics-listen`, `--log-level`, `--log-format`, `--enable-ui`, `--template-dir`, `--default-backend`, `--backend`, `--public-polite-mode`).

See [configs/bgpsieved.example.yaml](../../configs/bgpsieved.example.yaml) for the full schema.

### Operational CLI Modes

```bash
# Validate merged configuration and startup template plugins without binding ports
bgpsieved --config /etc/bgpsieve/bgpsieved.yaml --validate-config

# Print effective merged YAML with admin_token redacted
bgpsieved --print-config

# Print version and Alexandre Snarskii attribution
bgpsieved --version
```

### Environment Variables

| Variable | Purpose |
| --- | --- |
| `BGPSIEVE_CONFIG` | Explicit config file path (fail-fast if missing) |
| `BGPSIEVE_LISTEN` / `PORT` | Primary HTTP bind address (default `:8080`, falls back to `:$PORT`) |
| `BGPSIEVE_METRICS_LISTEN` | Optional internal bind (e.g., `127.0.0.1:9090`) for `/metrics`, `/admin/log-level`, and opt-in `/debug/pprof/*` |
| `BGPSIEVE_ENABLE_PPROF` | Mount `/debug/pprof/*` on `metrics_listen` (`true`/`false`) |
| `BGPSIEVE_UI_ENABLED` | Mount embedded Web UI `/` and `/docs` (`true`/`false`) |
| `BGPSIEVE_LOG_LEVEL` | `debug`, `info`, `warn`, `error` |
| `BGPSIEVE_LOG_FORMAT` | `json`, `gcp_json`, `text` |
| `BGPSIEVE_BACKENDS` | Allowlisted IRRd backends (`ntt=rr.ntt.net:43,radb=whois.radb.net:43`) |
| `BGPSIEVE_DEFAULT_BACKEND` | Default allowlisted backend name |
| `BGPSIEVE_PUBLIC_POLITE_MODE` | Enable per-backend outbound token-bucket + circuit breaker |
| `BGPSIEVE_CACHE_TTL` / `BGPSIEVE_CACHE_STALE_TTL` | Fresh and stale-if-error raw expansion cache lifetimes |
| `BGPSIEVE_MAX_ASNS_UNAUTH` / `BGPSIEVE_MAX_BATCH_UNAUTH` | Unauthenticated ASN and batch size safety caps |
| `BGPSIEVE_MAX_PREFIXES` | Most prefixes one request, or one batch's items together, may emit (default 500000); a request's `max_prefixes` can only lower it |
| `BGPSIEVE_TEMPLATE_DIR` | Startup-only directory of `*.tmpl` runtime vendor plugins |
| `BGPSIEVE_CORS_ALLOWED_ORIGINS` | Allowed browser origins, comma separated |
| `BGPSIEVE_TRUSTED_PROXY_CIDRS` / `BGPSIEVE_TRUSTED_PROXY_HEADER` | Trusted proxy networks and client address header |
| `BGPSIEVE_IRRD_IDENTIFY` / `BGPSIEVE_IRRD_UPSTREAM_TIMEOUT` | Registry identification and maximum upstream duration |
| `BGPSIEVE_SHUTDOWN_DRAIN` | Wait after readiness drops before closing listeners (default 5 seconds, zero disables the wait) |
| `BGPSIEVE_CACHE_MAX_ENTRIES` | Cache entry ceiling |
| `BGPSIEVE_MAX_CONCURRENT_REQUESTS` | Concurrent generation ceiling |
| `BGPSIEVE_RATE_LIMIT_RPM_PER_IP` / `BGPSIEVE_NOCACHE_LIMIT_RPM_PER_IP` | Requests per minute by client for general use and forced refresh |
| `BGPSIEVE_RPKI_VRPS_PATH` / `BGPSIEVE_RPKI_VRPS_URL` | Local or remote validation export, mutually exclusive |
| `BGPSIEVE_RPKI_SLURM_PATH` | Optional local validation overrides |
| `BGPSIEVE_RPKI_MAX_AGE` / `BGPSIEVE_RPKI_REFRESH_INTERVAL` | Maximum source age and time between reloads |
| `BGPSIEVE_ADMIN_TOKEN` | Bearer token of at least 32 bytes gating `GET /v1/cache/stats`, `DELETE /v1/cache`, `PUT /admin/log-level`, and elevated batch/ASN limits |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP/HTTP trace collector endpoint (e.g., `http://jaeger:4318`; noop when unset) |

## Embedded Web UI & Non-Polling Status Strip

When `--enable-ui=true` (default), `bgpsieved` mounts:

- `GET /`: Interactive filter playground dynamically populated from `GET /v1/info` (automatically listing any `--template-dir` plugins), live `bgpsieve` CLI and `curl` command builder, per-query stats bar, and a **non-polling** `/v1/status` banner (fetches once on load and on manual Refresh or Generate, with no background `setInterval`, SSE, or WebSocket timers, so an idle tab sends no traffic).
- `GET /docs` & `GET /openapi.yaml`: Self-hosted interactive OpenAPI 3.1 viewer with strict CSP (`default-src 'self'; script-src 'self'`).
- `GET /robots.txt`: Disallows crawler indexing of `/v1/`.

Pass `--enable-ui=false` (or `BGPSIEVE_UI_ENABLED=false`) for headless API-only deployments.

## HTTP API Examples

### Single Filter Generation (`POST /v1/generate`) with W3C `traceparent`

```bash
curl -sS -X POST http://localhost:8080/v1/generate \
  -H 'Content-Type: application/json' \
  -H 'Accept: text/plain' \
  -H 'traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' \
  -d '{"vendor":"cisco","name":"PEER-IN","objects":["AS20597"],"aggregate":true}'
```

### Batch Generation (`POST /v1/generate/batch`)

```bash
curl -sS -X POST http://localhost:8080/v1/generate/batch \
  -H 'Content-Type: application/json' \
  -d '{
    "requests": [
      {"vendor": "cisco", "name": "PEER-V4", "objects": ["AS20597"], "aggregate": true},
      {"vendor": "juniper", "generation": "eacl", "name": "PEER-J", "objects": ["AS20597"], "aggregate": true}
    ]
  }'
```

### Backend selection and route validation

A file that omits `irrd.backends` inherits the default list. An explicit map replaces it. An empty map fails validation. The environment list replaces the file list and repeated `--backend` flags update named entries. The preview shows a backend name. Set `IRRD_SERVER` locally to its host and port.

After a failed validator load, the service retries with randomized backoff starting within five seconds and doubling up to the configured refresh interval. A successful load restores the normal schedule.

For Resource Public Key Infrastructure (RPKI) pruning, point `BGPSIEVE_RPKI_VRPS_PATH` at a validator export containing validated route origin authorization payloads (VRPs). Alternatively set `BGPSIEVE_RPKI_VRPS_URL` to an encrypted source. Cleartext is limited to numeric loopback addresses. Redirects cannot change host or scheme. The server uses the export timestamp, falling back to the file modification time or Last-Modified. Set `VRP_FILE` to the equivalent full export when running the preview locally.

Check `/v1/rpki` before sending `rpki_drop_invalid=true`. The service returns 503 with Retry-After until it has fresh data. Empty, malformed or unexpectedly small replacements leave the last good snapshot active while fresh. A drop of more than half requires investigation. Both listeners require the same administrator credential for log-level changes and profiling. Without a credential those operations are disabled. Keep the metrics listener private.

### Strict inputs

Set `fail_on_missing=true` to require a usable expansion from each root in at least one requested address family. An empty nested member is allowed when the root has another usable member. A missing root gives 404, including an individual batch item. Use `unknown_origin_policy` for both query and body. The query also accepts the older `unknown_origin` spelling. Conflicting values and malformed booleans return 400. With pruning enabled, statistics report the effective policy. An upstream lookup error fails the request.

### Conditional requests and forced refresh

Weak entity tags identify the policy and renderer build. Per-call timing and cache statistics may change while the configuration stays the same. Each batch uses a single validator snapshot. A failed replacement keeps the previous policy until its source timestamp exceeds the age limit.

Health, readiness, service information, status, validator state and administrative statistics send `Cache-Control: private, no-store`. Problem responses and stale fallback results use the same policy. Limit shared caching to fresh public filters. Forward conditional and authenticated requests to the service.

A matching `If-None-Match` (including `*`) returns 304 for GET or HEAD and 412 for POST to `/v1/generate`. Missing required objects still return 404 and limit errors still return 422. A condition never suppresses these errors.

```bash
# Capture the entity tag with HEAD
ETAG=$(curl -sSI http://localhost:8080/v1/prefix-lists/cisco/AS20597 | awk -F': ' '/^[Ee][Tt]ag:/ {gsub(/\r/,"",$2); print $2}')

# A match returns 304 without a body after validation and size checks.
curl -i -H "If-None-Match: ${ETAG}" http://localhost:8080/v1/prefix-lists/cisco/AS20597

# Force fresh upstream IRRd lookup (subject to stricter per-IP no-cache rate limit)
curl -sS -H 'Cache-Control: no-cache' http://localhost:8080/v1/prefix-lists/cisco/AS20597
```

Internet Protocol version 6 (IPv6) clients share a /64 allowance and a second /48 allowance of four times that rate. Polite mode applies the configured registry rate and burst to new cache misses across all backends. Fresh hits and callers joining existing work consume no additional miss tokens.

Generation requests share a deadline across all batch items. The service reserves up to one second before the configured write timeout for the error response. For Kubernetes, allow enough termination time for both `server.shutdown_drain` and `server.shutdown_timeout`, plus telemetry cleanup.

### Runtime Log Level Toggle & Cache Invalidation

```bash
# Toggle log level dynamically without restart (or send SIGHUP to reload from config)
curl -sS -X PUT http://localhost:8080/admin/log-level \
  -H "Authorization: Bearer ${BGPSIEVE_ADMIN_TOKEN}" \
  -H 'Content-Type: application/json' \
  -d '{"level":"debug"}'

# Invalidate cached expansions for one object or backend
curl -i -X DELETE "http://localhost:8080/v1/cache?backend=ntt&object=AS-ELTEL" \
  -H "Authorization: Bearer ${BGPSIEVE_ADMIN_TOKEN}"
```

## Observability

### Structured Logs (`log/slog`)
- Every completed HTTP generation request emits **one canonical wide `Info` log** at the transport boundary containing `method`, `vendor`, `generation`, `status`, `prefixes_v4`, `prefixes_v6`, `asns`, `irrd_queries`, `cache_status`, `duration_ms`, plus `trace_id` and `span_id` (or `logging.googleapis.com/trace` and `logging.googleapis.com/spanId` under `gcp_json`).
- Stage-level diagnostics log at `Debug`; rejections/fallbacks log at `Warn`; upstream errors log at `Error`.

### Prometheus Metrics (`GET /metrics` on `--metrics-listen`)
Registered onto an isolated `prometheus.Registry` via `go-kit/kit/metrics/prometheus` with strictly bounded labels:
- `bgpsieve_requests_total{method,vendor,generation,status}`
- `bgpsieve_request_duration_seconds{method,vendor,generation}`
- `bgpsieve_requests_in_flight{method}`
- `bgpsieve_cache_lookups_total{result}` (`hit`, `miss`, `coalesced`, `stale`)
- `bgpsieve_expansion_prefixes{family}`, `bgpsieve_expansion_asns{generation}`
- `bgpsieve_irrd_queries_total{backend,command,reply_code}`, `bgpsieve_irrd_query_duration_seconds{backend,command}`
- `bgpsieve_irrd_pool_connections{backend,state}`, `bgpsieve_irrd_pool_evictions_total{backend,reason}`
- `bgpsieve_irrd_polite_throttled_total{backend,reason}`, `bgpsieve_irrd_circuit_breaker_state{backend}`

## Kubernetes Probes Example

```yaml
livenessProbe:
  httpGet:
    path: /healthz
    port: 8080
  initialDelaySeconds: 2
  periodSeconds: 10
readinessProbe:
  httpGet:
    path: /readyz
    port: 8080
  initialDelaySeconds: 2
  periodSeconds: 5
```
