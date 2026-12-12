# Pre-release verification

## Memory and throughput

For each fresh, full validator export, start a new process on Linux. Set `BGPSIEVE_EXPORT` to the absolute path of the input file outside the checkout. The test allows up to 768 mebibytes of input to accommodate Routinator's extended source records. This leaves the server's default 128 mebibyte input limit unchanged.

```sh
GOMEMLIMIT=450MiB GOMAXPROCS=4 go test -tags=scale -count=1 -v -run '^TestFullExport$' ./internal/httpapi
go test -run '^$' -bench 'BenchmarkFormatVendors|BenchmarkIRRdPipeline' -benchmem ./format ./irrd
```

The second load holds the old table while rendering filters. Allocation totals include those requests. Linux reports the process high-water mark in kibibytes, cumulative across both loads. Reserve space for the daemon, cache and concurrent expansions before enabling validation. The delayed transport benchmark charges two milliseconds per write. The loopback case has no added delay.

## Unpublished packages

Use a clean checkout with no existing `dist` directory. Install GoReleaser 2.20.6 and Syft. Both Linux architectures require native or emulated container support.

```sh
goreleaser check
goreleaser release --snapshot --skip=sign
scripts/verify-release.sh --snapshot dist
scripts/check-packages.sh dist amd64 arm64
```

The script verifies checksums and installs both programs in fresh Debian, Fedora and Alpine containers. It checks installed versions, manual pages, optional compatibility links, a literal route fixture and the example server configuration. Snapshot packages are unsigned. Release verification also requires a signed checksum file and a software inventory for every archive.

## Stable release

Freeze a green main commit, record both scanned image index digests, and obtain an independent security review and a release decision. Confirm the last three scheduled nightlies ran successfully on that exact commit on consecutive days. Manual runs can diagnose failures. They do not count toward the three nights.

```sh
scripts/scan-images.sh HEAD
gh api 'repos/jonreyna/bgpsieve/actions/workflows/nightly.yml/runs?event=schedule&per_page=3' |
  python3 scripts/check-nightlies.py "$(git rev-parse HEAD)"
```

After approval, the stable version tag triggers the release workflow. It checks the nightly history, rescans the binaries and uploads a draft. Before publication it verifies the Sigstore bundle against the exact tag and workflow, checks every package, archive and Software Package Data Exchange (SPDX) inventory, and promotes the scanned image indexes without rebuilding. Container version output retains the build commit. The signed packages use the release version.

Download the published assets into an empty directory. Set `TAG` to the exact stable tag. Run the verification script from a trusted checkout with Cosign 3 installed.

```sh
gh release download "$TAG" --dir artifacts
scripts/verify-release.sh "$TAG" artifacts
```

Record the first published module version as the library compatibility baseline. On verification failure, stop promotion. Keep the previous deployment digest and configuration, or restore both and repeat readiness and filter checks. Correct already published packages with a new version.
