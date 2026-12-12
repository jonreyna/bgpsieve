# Changelog

All notable changes to `bgpsieve` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Full `bgpq4` 1.17 compatibility personality alongside `bgpq3` v0.1.38 and native `bgpsieve` modes, selectable via `--compat` (`native`, `bgpq3`, `bgpq4`), `BGPSIEVE_COMPAT`, or `argv[0]` symlink basename (`/usr/lib/bgpsieve/compat/bgpq3` and `/usr/lib/bgpsieve/compat/bgpq4`).
- Five `bgpq4` vendor renderers: Arista EOS (`-e`), MikroTik RouterOS v6 (`-K`) and v7 (`-K7`), Nokia SR Linux (`-n2`), and Huawei XPL (`-u`).
- Juniper origin `as-list-group` generation (`-H <asn>` in `bgpq4` mode / `as-list` in the library and HTTP API) and `%a`/`%A` custom format specifiers (`-F`) plus `-AF` support in `bgpq4` mode.
- IRRd 4 single-query prefix expansion (`!a4`/`!a6` with `!a` capability probe and automatic fallback) and IRRd 4.4 server-side set exclusion (`!e` with automatic clear and client-side BFS fallback).
- Opt-in automation safety flags across all personalities: `--fail-on-missing`, `--max-asns`, `--timeout`, `--no-delete`, and `--previous FILE`, plus documented native exit codes (`0`..`7`).
- Zero-dependency `rpki` package with RFC 6811 route origin validation (including AS0 VRPs), JSON loaders for `rpki-client`, Routinator, and legacy RIPE validator exports, RFC 8416 SLURM filters and assertions, and IRRd `RPKI` pseudo-object loading with `max-length` support.
- Origin-aware IRR expansion (`expand.OriginIndex`), so cached expansions keep each prefix's origin ASNs.
- CLI and library RPKI-Invalid pruning (`--rpki-vrps`, `--rpki-slurm`, `--rpki-irr-source`, `--rpki-max-age`, `--rpki-max-bytes`, `--rpki-drop-invalid`, `--unknown-origin`), running after bogon stripping and before refinement/aggregation, with native exit code `6` on stale VRP datasets and `7` when the VRP or SLURM input fails to load.
- Server-managed RPKI support in `bgpsieved`: periodic background VRP refresh with atomic table swaps, SSRF-safe config-only VRP URLs, `GET /v1/rpki`, RPKI status in `GET /v1/status`, `rpki_drop_invalid` and `unknown_origin_policy` request options, entity tag invalidation on effective policy changes, `503 rpki_stale` problem responses, and Prometheus metrics (`bgpsieve_rpki_vrps`, `bgpsieve_rpki_age_seconds`, `bgpsieve_rpki_refresh_total`).
- Differential C-oracle test suites for `bgpq3` v0.1.38, `bgpq4` 1.17, and Debian stable's `bgpq4` 1.12, deterministic pairwise flag-combination tests, consumer harnesses (ARouteServer, Peering Manager, IXP Manager, `bgpq4` manual examples), CLI flag fuzzing, and a test-checked deviation list in [docs/DEVIATIONS.md](docs/DEVIATIONS.md).
- Release packaging improvements: `.deb`/`.rpm`/`.apk` packages via GoReleaser nFPM with opt-in `/usr/lib/bgpsieve/compat/{bgpq3,bgpq4}` symlinks, `freebsd/arm64` builds, man pages (`bgpsieve(1)`, `bgpsieved(1)`), Sigstore Cosign keyless checksum signing, reproducible-build verification in CI, OpenSSF Scorecard workflow, and a multi-arch `ghcr.io/jonreyna/bgpsieve` CLI container image.

### Changed
- Hyper-aggregation with Resource Public Key Infrastructure (RPKI) pruning is rejected before rendering. For refinement, use a complete validator export with `--rpki-vrps`. Registry-only validation supports exact queries.
- `--fail-on-missing` checks every requested root. Native mode exits with code 4 for missing roots. Service requests return 404 before evaluating conditional headers. Successful conditional reads can return 304 and matching conditional writes return 412.
- Explicit backend maps replace defaults. Use a token of at least 32 bytes to enable administrative operations on either listener. Set `server.shutdown_drain` to control the wait between failed readiness and listener shutdown.
- Validator loads stream records and reject duplicate policy fields. Refresh failures retain the last fresh policy and retry with backoff. Weak entity tags track policy content and the renderer.
- Registry work is bounded across chunks and covering lookups. Broken sessions reconnect and temporary exclusions are isolated by batch.
- Breaking library changes before the first stable release. Convert expansion results to the distinct root `RawResult` type. Read transformed origins through `format.Origins` and copy returned records freely. Use `asn.ASN` for validator inputs and `rpki.IRRdOptions` for registry loading. The zero validation state is now `NotEvaluated`. Use `format.Options.Compat` instead of individual rendering switches. Native as-list command syntax remains reserved for future work. Use `--compat bgpq4 -H` for origin lists.
- Registry metadata is copied at the boundary. Callers can match validation field constants, `ErrorPrefixLimit`, `ErrNilExpander`, `ErrInvalidObject` and `ErrTooManyASNs`.
- Default IRRd server in native `bgpsieve` mode changed to `rr.ntt.net:43` (matching `bgpq4` and `bgpsieved`). `bgpq3` compatibility mode retains `whois.radb.net:43`.
- Security reporting policy published in [SECURITY.md](SECURITY.md).
- `bgpsieved` caps the prefixes one request emits, and the prefixes a batch's items emit together, at `limits.max_prefixes` (`BGPSIEVE_MAX_PREFIXES`, default 500000). A request's `max_prefixes` can lower the cap but not raise it; going past it is a `422 limit_exceeded`.
- Native mode, the library's zero-value `Compat`, and the HTTP API keep 32-bit ASNs instead of folding them into AS23456, as `bgpq4` does. `-3` and the API's `asn32` now matter only in `bgpq3` mode, and the web UI drops its 32-bit ASN checkbox.
- `rpki.LoadFile` and `rpki.LoadSLURMFile` take a `context.Context`.
- `format.Interface.Format` takes a `context.Context` as its first parameter.
- Renamed package `expander` to `expand`, `format.CustomFormatter` to `format.Custom`, `format.TemplateFormatter` to `format.Template` (with `format.NewTemplate`), `bgpsieve.ValidationError` to `bgpsieve.ErrorValidation`, `irrd.ProtocolError` to `irrd.ErrorProtocol`, `radix.NewIPv4Tree`/`NewIPv6Tree` to `radix.IPv4Tree`/`IPv6Tree`, and the `Middleware*` types/constructors to `*Middleware` (`ExpanderMiddleware`, `GeneratorMiddleware`, `RendererMiddleware`, `TransformerMiddleware`, `irrd.QuerierMiddleware`).
- `bgpsieve.NewExpander`, `NewGenerator`, `NewRenderer`, and `DefaultTransformer` return concrete `*Func` types instead of interfaces.
- Sentinel error messages now match their variable names word for word without package prefixes.
- Pinned Go `1.27.5` uniformly across `go.mod`, Dockerfiles, and GitHub workflows, pinned `golangci-lint` `v2.15.0` and `govulncheck` `v1.10.0` in `.githooks/pre-commit`, and enabled strict `golangci-lint` `default: all` configuration.

### Removed
- The optional Google Cloud Storage second-level cache in `bgpsieved` (`cache.gcs_bucket`, `BGPSIEVE_CACHE_GCS_BUCKET`) and the Cloud Run deploy workflow. The in-memory cache is the only cache. A config file that still sets `cache.gcs_bucket` fails to load, since unknown keys are rejected, so remove the key before upgrading.

### Fixed
- `bgpsieved` resets the connection when a streamed response fails after its `200` status line is sent, instead of ending the body early, so a complete `200` always carries the whole filter. This covers render errors and the size caps for `text/plain`, JSON, and batch responses.
- Batch items honor `fail_on_missing`: a missing or empty object fails that item with a `404 not_found` problem instead of returning an empty filter.
- JSON responses stream their prefix entries instead of building the whole body in memory, and stop at 64 MiB.
- `--rpki-irr-source` reads the RPKI pseudo-objects, `max-length` included, straight from the `!r<prefix>,L` reply. It used to follow up with `!mroute,<prefix>`, which IRRd 4 can't answer because it keys route objects by prefix and origin, so it loaded no VRPs and pruned nothing. An IRRd error reply now fails the load.
- With RPKI pruning on, `-R` and `-r` stop at the longest length RPKI allows for each prefix, so a refined range no longer admits more-specifics that validation marks Invalid by `maxLength`.
- RPKI freshness fails closed: a VRP dataset with no export time, file modification time, or `Last-Modified` header is stale, and so is one dated more than five minutes in the future. VRP URLs use `Last-Modified` when the JSON has no export time, and the load time no longer counts as the data's time.
- A VRP dataset with no valid entry is rejected, and the CLI reports how many malformed entries it skipped.
- RPKI pruning on a raw result without an origin index fails with `ErrMissingOrigins` instead of keeping every prefix.
- RPKI flags given without `--rpki-drop-invalid`, `--rpki-drop-invalid` with an AS-path, AS-set, or AS-list mode, and `--rpki-max-age` with `--rpki-irr-source` are usage errors instead of doing nothing.
- SLURM files with members RFC 8416 doesn't define are rejected, `maxPrefixLength` errors say what is wrong, and `SLURMAdded` counts only assertions that add a VRP.
- When `--fail-on-missing` is set and RPKI pruning drops every prefix, the error says so (`ErrAllInvalid`) instead of reporting a missing object. A VRP URL that can't be reached exits `7` instead of `2`, which means the IRR server is unreachable.
- Native mode writes Cisco IOS and Arista EOS `-f 0` lists as `^([0-9]+_)*(...)$`, so a list holding AS100 no longer also matches AS1100. `bgpq3` mode keeps C `bgpq3`'s `^.*(...)$`.
- Huawei XPL `-f 0` matches paths whose origin is in the set; it used to anchor on AS0 and match nothing. Native mode also drops the comma that `bgpq4` 1.17 leaves after the `as-path-list` name.
- Native mode rejects `-n2` and `-H <number>`, which in `bgpq4` mean Nokia SR Linux and an origin as-list but in native mode would quietly mean SR OS MD-CLI with AS23456 and hyper-aggregation.
- `--previous` treats a missing file as empty, so a first run exits `3` instead of failing. It refuses anything but a regular file of at most 256 MiB, reports output whose lines only moved as `reordered`, and `--timeout` covers reading it and the VRP and SLURM files.
- Every renderer in package `format` checks `Name` and `Match`, not only `Request.Validate`. Newlines, braces, semicolons, and comment starts in `Match` need the new `AllowMatchDelimiters` option, which the CLI sets.
