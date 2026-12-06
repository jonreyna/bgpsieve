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
- Opt-in automation safety flags across all personalities: `--fail-on-missing`, `--max-asns`, `--timeout`, `--no-delete`, and `--previous FILE`, plus documented native exit codes (`0`..`5`).
- Differential C-oracle test suites for `bgpq3` v0.1.38, `bgpq4` 1.17, and Debian stable's `bgpq4` 1.12, deterministic pairwise flag-combination tests, consumer harnesses (ARouteServer, Peering Manager, IXP Manager, `bgpq4` manual examples), CLI flag fuzzing, and a test-checked deviation list in [docs/DEVIATIONS.md](docs/DEVIATIONS.md).
- Release packaging improvements: `.deb`/`.rpm`/`.apk` packages via GoReleaser nFPM with opt-in `/usr/lib/bgpsieve/compat/{bgpq3,bgpq4}` symlinks, `freebsd/arm64` builds, man pages (`bgpsieve(1)`, `bgpsieved(1)`), Sigstore Cosign keyless checksum signing, reproducible-build verification in CI, OpenSSF Scorecard workflow, and a multi-arch `ghcr.io/jonreyna/bgpsieve` CLI container image.

### Changed
- Default IRRd server in native `bgpsieve` mode changed to `rr.ntt.net:43` (matching `bgpq4` and `bgpsieved`). `bgpq3` compatibility mode retains `whois.radb.net:43`.
- Security reporting policy published in [SECURITY.md](SECURITY.md).
