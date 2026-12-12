# bgpsieve

[![Go Version](https://img.shields.io/badge/Go-1.27.5-00ADD8?logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/License-BSD--2--Clause-blue.svg)](LICENSE)

**bgpsieve** is a Go rewrite of [`bgpq3`](https://github.com/snar/bgpq3) and [`bgpq4`](https://github.com/bgp/bgpq4), the tools that build BGP router filters from Internet Routing Registry (IRR) data, plus safety and automation features neither one ships. It comes in three parts: a core library with no third-party dependencies, a drop-in `bgpq3`/`bgpq4` command (`bgpsieve`), and an HTTP service (`bgpsieved`).

> **Attribution**: Derived from and drop-in compatible with **`bgpq3`**, originally created and maintained by **Alexandre Snarskii** (`snar@snar.spb.ru`, 2007-2026), with full **`bgpq4`** compatibility. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## How bgpsieve compares with bgpq3 and bgpq4

bgpsieve runs in three personalities selected by `--compat` (`native`, `bgpq3`, `bgpq4`), then `BGPSIEVE_COMPAT`, then `argv[0]` (invoking via a symlink named `bgpq3` or `bgpq4`). Differential suites check output byte-for-byte against C `bgpq3` (`v0.1.38`), C `bgpq4` (`1.17`), and Debian stable's `bgpq4` (`1.12`) on every change (see [docs/DEVIATIONS.md](docs/DEVIATIONS.md)).

| | `bgpq3` | `bgpq4` | bgpsieve |
| --- | --- | --- | --- |
| Language | C | C | Go |
| Output formats | Cisco IOS and IOS XR, JunOS, Nokia SR OS, Huawei VRP, BIRD, OpenBGPD, JSON, `-F` | `bgpq3`'s, plus Arista EOS, MikroTik RouterOS 6 and 7, Nokia SR Linux, Huawei XPL | All 15 `bgpq3` and `bgpq4` formats, plus your own Go templates (`--template-dir`) |
| `SOURCE::OBJECT` registry pinning | No | Yes (1.7) | Yes |
| IRRd 4 `!a` query & 4.4 `!e` exclusion | No | Yes | Yes (with automatic fallback) |
| JunOS origin `as-list-group` (`-H`) | No | Yes (`-H <asn>`) | Yes (`-H <asn>` in `bgpq4` mode; hyper-aggregation stays on `--hyper` and native `-H`) |
| Go library | No | No | Yes (zero third-party deps) |
| HTTP service | No | No | Yes (`bgpsieved`) |
| Bogon filtering | No | No | Yes (`--strip-bogons`) |
| RPKI validation & pruning | No | No | Yes. Refinement requires a full export. Hyper-aggregation with pruning is rejected. |
| Safety caps & diffing | No | No | Yes (`--fail-on-missing`, `--max-prefixes`, `--max-asns`, `--timeout`, `--no-delete`, `--previous`) |
| Default IRR server | `whois.radb.net` | `rr.ntt.net` | `rr.ntt.net` (`whois.radb.net` in `bgpq3` mode) |

What bgpsieve adds, in more detail:

- **One binary for `bgpq3` and `bgpq4`.** Packages install optional symlinks under `/usr/lib/bgpsieve/compat/bgpq3` and `/usr/lib/bgpsieve/compat/bgpq4` rather than taking over `PATH`, so you can opt in per tool (ARouteServer, Peering Manager, IXP Manager) or pass `--compat bgpq4`.
- **A library.** The same expansion, aggregation, and rendering the command uses, behind one-method interfaces, so a Go program can generate filters without spawning a subprocess.
- **An HTTP service.** `bgpsieved` serves JSON or streaming `text/plain`, generates several filters in one batch request, caches raw IRR expansions, publishes an OpenAPI spec, exports Prometheus metrics and OpenTelemetry traces, and can serve a small web UI. See [cmd/bgpsieved/README.md](cmd/bgpsieved/README.md).
- **Opt-in safety and automation flags.** `--fail-on-missing`, `--strip-bogons`, `--max-prefixes N`, `--max-asns N`, `--timeout D`, `--no-delete`, and `--previous FILE` work in every personality and stay off by default so existing scripts don't break. Native mode returns distinct exit codes (`0` ok/unchanged, `1` error, `2` IRR unreachable/timeout, `3` output changed vs `--previous`, `4` missing/empty object or every prefix RPKI-Invalid, `5` cap exceeded, `6` RPKI VRP dataset stale or undated, `7` RPKI VRP or SLURM input failed to load).
- **RPKI route origin validation.** Load VRPs from `rpki-client`, Routinator, or RIPE validator JSON (`--rpki-vrps`), apply RFC 8416 SLURM overrides (`--rpki-slurm`), or read IRRd `RPKI` pseudo-objects with `max-length` (`--rpki-irr-source`), then prune RPKI-Invalid prefixes (`--rpki-drop-invalid`) before refinement and aggregation. Hyper-aggregation cannot be combined with pruning. Use a full export for refinement. With pruning on, `-R` and `-r` stop at the longest length RPKI allows for each prefix, so a refined range never admits an Invalid more-specific. `bgpsieved` refreshes configured VRP datasets atomically in the background and reports status at `GET /v1/rpki` and `GET /v1/status`.
- **Output templates.** `--template-dir` loads extra vendor formats from Go templates at startup, selected with `--vendor template:<name>`, without rebuilding.
- **Safety under concurrency.** All state is per request, connections to IRR servers are pooled, and expansion of large prefix ranges and IRR replies is bounded. Intentional fixes over the C implementations are listed in [docs/DEVIATIONS.md](docs/DEVIATIONS.md).

The comparison reflects `bgpq4` 1.17 (November 2026), from its [README](https://github.com/bgp/bgpq4) and [CHANGES](https://github.com/bgp/bgpq4/blob/main/CHANGES).

## Architecture Overview

```mermaid
flowchart LR
    subgraph Entrypoints["Entrypoints & Go kit Service Layer"]
        CLI["cmd/bgpsieve (Drop-in bgpq3 CLI via pborman/getopt/v2)"]
        HTTP["cmd/bgpsieved (Go kit HTTP Transport + otelhttp + Embedded Web UI)"]
        OBS["internal/obs (Go kit Middlewares: slog, kit/metrics/prometheus, OTel)"]
    end

    subgraph Core["Core Go Library (Zero Third-Party Deps)"]
        API["bgpsieve (1-Method Interfaces: Expander, Transformer, Renderer, Generator)"]
        EXP["expand"]
        RADIX["radix (netip.Prefix Trie + Clone)"]
        ASN["asn (Paged uint64 Bitset)"]
        IRRD["irrd (1-Method Querier, Pipeline, Pool & Polite Middleware)"]
        FMT["format (VendorSpec + 1-Method Interface)"]
    end

    CLI --> API
    HTTP --> OBS
    OBS --> API
    API --> EXP
    EXP --> IRRD
    EXP --> RADIX
    EXP --> ASN
    API --> FMT
    RADIX --> FMT
    ASN --> FMT
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for detailed protocol sequence diagrams, radix tree aggregation mechanics, and interface contracts, and [cmd/bgpsieved/README.md](cmd/bgpsieved/README.md) for HTTP service operations and observability.

## Quickstart

### 1. Drop-In CLI (`cmd/bgpsieve`)

```bash
go install github.com/jonreyna/bgpsieve/cmd/bgpsieve@latest
```

`bgpsieve` supports all 39 `bgpq3` POSIX short flags (including bundled flags, numeric flags `-2`/`-3`/`-4`/`-6`, counters `-dd`/`-AA`, attached values `-f0`, `IRRD_SOURCES`, and `EXCEPT` stoplists) and can be aliased or symlinked directly as `bgpq3`:

```bash
# Cisco IOS aggregated IPv4 prefix-list
bgpsieve -Al ELTEL-V4 AS-ELTEL

# Juniper JunOS route-filter policy-statement with refinement and match clause
bgpsieve -AJEl eltel/specifics -r 29 -R 32 -M "community blackhole" AS20597

# IPv6 prefix-list with explicit IRRd source priority
bgpsieve -6Al ELTEL-V6 -S RIPE,RADB AS-ELTEL

# 32-bit AS-path filter with route-validated ASNs and stoplist
bgpsieve -J3wf 20597 -l eltel-as AS-ELTEL EXCEPT AS64496

# Custom user-defined format (-F)
bgpsieve -6F "%n/%l;\n" AS20597
```

### 2. Core Go Library (`github.com/jonreyna/bgpsieve`)

The root package and all core subpackages (`asn`, `radix`, `irrd`, `expand`, `rpki`, `format`) have **zero third-party dependencies**:

```go
package main

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
)

func main() {
	pool := irrd.NewPool(&irrd.PoolConfig{
		MaxIdlePerKey: 4,
		MaxTotalConns: 32,
		DialTimeout:   5 * time.Second,
	})
	defer func() { _ = pool.Close() }()

	reg := format.DefaultRegistry()
	gen := bgpsieve.NewGenerator(
		bgpsieve.NewExpander(pool),
		bgpsieve.DefaultTransformer(),
		bgpsieve.NewRenderer(reg),
		reg,
	)

	req := &bgpsieve.Request{
		Vendor:        bgpsieve.VendorJuniper,
		Generation:    bgpsieve.GenEACL,
		AddressFamily: bgpsieve.IPv4,
		Name:          "eltel/specifics",
		Objects:       []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.0.0/22"},
		Aggregate:     true,
		Match:         "community blackhole",
	}

	var out bytes.Buffer
	if _, err := gen.Generate(context.Background(), req, &out); err != nil {
		panic(err)
	}
	fmt.Print(out.String())
}
```

### 3. Production HTTP Service (`cmd/bgpsieved`)

```bash
go install github.com/jonreyna/bgpsieve/cmd/bgpsieved@latest

# Zero-config startup with embedded Web UI (http://localhost:8080) and /docs
bgpsieved --listen :8080 --backend ntt=rr.ntt.net:43 --default-backend ntt
```

Generate filters via JSON or direct streaming `text/plain`:

```bash
curl -sS -X POST http://localhost:8080/v1/generate \
  -H 'Content-Type: application/json' \
  -H 'Accept: text/plain' \
  -d '{
    "vendor": "juniper",
    "generation": "eacl",
    "name": "eltel/v4",
    "objects": ["RIPE::AS20597"],
    "aggregate": true,
    "strip_bogons": true
  }'
```

## Vendor & Feature Support Matrix

| Vendor | CLI Flag | API Token | `prefix-list` | `eacl` (`-E`) | `route-filter-list` (`-z`) | `as-path` (`-f`) | `oas-path` (`-G`) | `as-set` (`-t`) | `as-list` (`-H`) | Mixed AF (`-x`) |
| --- | :---: | --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Cisco IOS | *(default)* | `cisco` | Yes | Yes (IPv4) | - | Yes | Yes | - | - | - |
| Cisco IOS XR | `-X` | `cisco-xr` | Yes | - | - | Yes | Yes | - | - | - |
| Arista EOS | `-e` | `arista` | Yes | Yes (IPv4) | - | Yes | Yes | - | - | - |
| Juniper JunOS | `-J` | `juniper` | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| JSON | `-j` | `json` | Yes | - | - | Yes | - | Yes | - | Yes |
| BIRD | `-b` | `bird` | Yes | - | - | Yes | - | Yes | - | - |
| OpenBGPD | `-B` | `openbgpd` | Yes | Yes | - | Yes | Yes | Yes | - | - |
| Nokia SR OS (Classic) | `-N` | `nokia` | Yes | Yes | - | Yes | Yes | - | - | - |
| Nokia SR OS (MD-CLI) | `-n` | `nokia-md` | Yes | Yes | - | Yes | Yes | - | - | - |
| Nokia SR Linux | `-n2` (`bgpq4`) / `--vendor nokia-srl` | `nokia-srl` | Yes | Yes | - | - | - | - | - | - |
| Huawei VRP | `-U` | `huawei` | Yes | - | - | Yes | Yes | - | - | - |
| Huawei XPL | `-u` | `huawei-xpl` | Yes | - | - | Yes | Yes | - | - | - |
| MikroTik RouterOS v6 | `-K` | `mikrotik6` | Yes | - | - | - | - | - | - | - |
| MikroTik RouterOS v7 | `-K7` (`bgpq4`) / `--vendor mikrotik7` | `mikrotik7` | Yes | - | - | - | - | - | - | - |
| Custom Format | `-F <fmt>` | `format` | Yes | - | - | - | - | - | - | Yes |
| Startup Templates | `--template-dir` | `template:<name>` | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |

## Migration Notes from C `bgpq3` and `bgpq4`

`bgpsieve` is verified byte-for-byte against upstream C `bgpq3` (`v0.1.38`), C `bgpq4` (`1.17`), and Debian stable's `bgpq4` (`1.12`) across differential, pairwise, and consumer suites in `internal/oracle`. Every intentional safety and correctness deviation is documented and test-checked in [docs/DEVIATIONS.md](docs/DEVIATIONS.md).

1. **Zero global mutable state**: All expansion, radix tree, and formatter state is request-scoped and race-free.
2. **Safe `-F` format validation**: Malformed trailing `%` or unknown format specifiers fail cleanly during validation without out-of-bounds reads.
3. **Bounded RPSL range expansion & IRRd framing**: Prevents memory exhaustion on malicious or huge `A<len>` payloads or `0.0.0.0/0^0-32` ranges.
4. **32-bit ASN & IPv6 safety**: Uses Go `net/netip.Prefix` and a paged `uint64` ASN bitset instead of raw pointer arithmetic.
5. **PeeringDB/`bgpq4`-style `SOURCE::OBJECT` pinning**: Supported natively in both the CLI and HTTP API alongside `-S` source lists.

## Testing, Verification, Benchmarks & Fuzzing

After cloning, turn on the repository's Git hooks once. The pre-commit hook
refuses binary files and runs `golangci-lint` at the version it pins, the same
checks CI's lint job runs:

```bash
git config core.hooksPath .githooks
```

```bash
make test              # Run unit tests across all packages
make race              # Run race detector (-race -count=3)
make test-integration  # Run Tier-1 hermetic integration tests (CLI + HTTP + OTLP)
make test-diff         # Build reference C bgpq3, bgpq4 1.17, and bgpq4 1.12 and run oracle suites
make test-live         # Run Tier-2 polite live IRRd smoke tests (<= 10 small queries)
make test-e2e          # Run Tier-3 Docker Compose E2E (bgpsieved + Prometheus + Jaeger)
make bench             # Run all Go benchmarks with -benchmem
make fuzz              # Run smoke fuzzing (FUZZTIME=10s) across all Fuzz* targets
make lint              # Check for binaries, formatting, and lint (pinned golangci-lint)
make vet               # Run go vet
make vuln              # Run govulncheck vulnerability scan
make doc               # Verify go doc renders cleanly for every package
```

## Credits & License

- Original `bgpq3` design, algorithms, and stewardship: **Alexandre Snarskii** (`snar@snar.spb.ru`, 2007-2026).
- `bgpq4` compatibility reference: [bgp/bgpq4](https://github.com/bgp/bgpq4).
- Licensed under the **BSD 2-Clause License**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

See [release verification](docs/verification.md) for package checksums, signature verification, image scans and memory measurements.
