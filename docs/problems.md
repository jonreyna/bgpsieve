# Problem types

`bgpsieved` reports errors as [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem details (`application/problem+json`). Each response's `type` is a link to its section on this page, `title` is the HTTP status text, and `detail` says what went wrong for that request. Batch requests carry the same object in each failed item's `error` field.

```json
{
  "type": "https://github.com/jonreyna/bgpsieve/blob/main/docs/problems.md#rate_limited",
  "title": "Too Many Requests",
  "status": 429,
  "detail": "rate limit exceeded"
}
```

## validation_error

**400 Bad Request.** The request is malformed: invalid JSON, an unknown vendor or generation, an invalid object or IRR source, or a `name` or `match` value with characters that aren't allowed. `detail` names the field. Fix the request before retrying.

## limit_exceeded

**422 Unprocessable Content.** The request is valid, but answering it would go past a configured limit: too many ASNs, too many prefixes (`max_prefixes`, or the server's `limits.max_prefixes` for one request or a batch's items together), an RPSL range that expands too far, an IRRd response over the payload cap, or output over the size cap. Narrow the request, for example by asking for a smaller AS-SET.

## rate_limited

**429 Too Many Requests.** The client sent more requests than its per-IP limit allows, or the server is already handling as many requests as it accepts at once. Wait for the number of seconds in the `Retry-After` header, then retry. For the per-IP limit, that is how long until your limit allows the request again.

## unauthorized

**401 Unauthorized.** An administrative endpoint was called without a valid `Authorization: Bearer` token.

## not_found

**404 Not Found.** A request with `fail_on_missing` named an IRR object that doesn't exist, or its objects expanded to nothing, including when RPKI pruning dropped every prefix (`detail` says which); in a batch, only that item fails. It also means an administrative endpoint was called on a server that has no admin token configured, so those endpoints are turned off.

## not_implemented

**501 Not Implemented.** The log level can't be changed at runtime on this server.

## upstream_timeout

**504 Gateway Timeout.** The IRRd lookup didn't finish within the upstream timeout. Retrying may succeed; a smaller request is more likely to.

## upstream_unavailable

**503 Service Unavailable.** Repeated IRRd failures opened the circuit breaker, so `bgpsieved` isn't sending queries to that backend for now. Retry after the breaker's open period (60 seconds by default).

## rpki_stale

**503 Service Unavailable.** RPKI pruning was requested, but the server's VRP dataset hasn't loaded yet or is older than `rpki.max_age`. Check `GET /v1/rpki` or retry once a fresh VRP export loads.

## upstream_error

**502 Bad Gateway.** The IRRd lookup failed for another reason, such as a dropped connection or a response that couldn't be parsed.
