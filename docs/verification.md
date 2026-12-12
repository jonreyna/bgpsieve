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
scripts/check-packages.sh dist amd64 arm64
```

The script verifies checksums and installs both programs in fresh Debian, Fedora and Alpine containers. It checks installed versions, manual pages, optional compatibility links, a literal route fixture and the example server configuration. Snapshot packages are unsigned. Release verification also requires a signed checksum file and a software inventory for every archive.
