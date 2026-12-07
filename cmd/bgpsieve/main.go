package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/rpki"
)

var version = "dev"

func main() {
	os.Exit(runMain())
}

func runMain() int {

	signal.Ignore(syscall.SIGPIPE)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return run(ctx, os.Args, os.Getenv, os.Stdout, os.Stderr)
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {

	cfg, err := parseCLIArgs(args, getenv)
	if err != nil {
		if errors.Is(err, errShowHelp) {
			writeUsage(stdout)
			return 0
		}

		if errors.Is(err, errShowVersion) {
			writeVersion(stdout)
			return 0
		}

		_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", err)
		return 1
	}

	reg, err := buildRegistry(cfg.templateDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", err)
		return 1
	}

	if cfg.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.timeout)
		defer cancel()
	}

	if code, ok := prepareRequest(ctx, cfg, reg, stderr); !ok {
		return code
	}

	var prev *previousOutput
	if cfg.previousFile != "" {
		prev, err = readPreviousOutput(ctx, cfg.previousFile)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "bgpsieve: read --previous %q: %v\n", cfg.previousFile, err)
			return exitCodeError
		}
	}

	pool := irrd.NewPool(&irrd.PoolConfig{
		MaxIdlePerKey: 1,
		MaxTotalConns: 4,
		Identify:      "bgpsieve/" + version,
		LocalAddr:     cfg.localAddr,
	})

	defer func() {
		if closeErr := pool.Close(); closeErr != nil && cfg.debugLevel > 0 {
			_, _ = fmt.Fprintf(stderr, "bgpsieve: close irrd pool: %v\n", closeErr)
		}
	}()

	exp := bgpsieve.NewExpander(pool)
	if cfg.debugLevel > 0 {
		logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
		exp = bgpsieve.MiddlewareExpanderLog(logger)(exp)
	}

	gen := buildGenerator(cfg, exp, reg, pool, stderr)
	return executeGenerate(ctx, cfg, gen, prev, stdout, stderr)
}

func prepareRequest(ctx context.Context, cfg *cliConfig, reg *format.Registry, stderr io.Writer) (int, bool) {

	if cfg.rpki.vrpsSource != "" {
		tbl, rpkiErr := loadStaticRPKITable(ctx, &cfg.rpki)
		if rpkiErr != nil {
			_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", rpkiErr)
			return exitCodeForRPKILoad(cfg.compat, rpkiErr), false
		}

		warnMalformedVRPs(stderr, tbl)
		cfg.request.RPKITable = tbl
	}

	if !cfg.rpki.useIRRSource {
		if valErr := cfg.request.Validate(reg); valErr != nil {
			_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", valErr)
			return exitCodeError, false
		}

		return exitCodeOK, true
	}

	// The IRR source loads the real table after expansion, so validate with
	// an empty one to still run every other RPKI check.
	checkReq := cfg.request
	checkReq.RPKITable = rpki.NewTable(nil, nil)
	if valErr := checkReq.Validate(reg); valErr != nil {
		_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", valErr)
		return exitCodeError, false
	}

	return exitCodeOK, true
}

func buildGenerator(cfg *cliConfig, exp bgpsieve.Expander, reg *format.Registry, pool *irrd.Pool, stderr io.Writer) bgpsieve.Generator {

	if cfg.rpki.useIRRSource && cfg.request.RPKIDropInvalid {
		return newIRRdRPKIGenerator(exp, bgpsieve.DefaultTransformer(), bgpsieve.NewRenderer(reg), pool, &cfg.rpki, stderr)
	}

	return bgpsieve.NewGenerator(exp, bgpsieve.DefaultTransformer(), bgpsieve.NewRenderer(reg), reg)
}

func executeGenerate(ctx context.Context, cfg *cliConfig, gen bgpsieve.Generator, prev *previousOutput, stdout, stderr io.Writer) int {

	if prev == nil {
		return executeStreaming(ctx, cfg, gen, stdout, stderr)
	}

	return executeWithPrevious(ctx, cfg, gen, prev, stdout, stderr)
}

func executeStreaming(ctx context.Context, cfg *cliConfig, gen bgpsieve.Generator, stdout, stderr io.Writer) int {

	bw := bufio.NewWriterSize(stdout, 64*1024)
	res, err := gen.Generate(ctx, &cfg.request, bw)
	if err != nil {
		if errors.Is(err, syscall.EPIPE) {
			return exitCodeOK
		}

		_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", err)
		return exitCodeForError(cfg.compat, err)
	}

	logRPKIDebugStats(stderr, cfg, res)

	if err := bw.Flush(); err != nil {
		if errors.Is(err, syscall.EPIPE) {
			return exitCodeOK
		}

		_, _ = fmt.Fprintf(stderr, "bgpsieve: write output: %v\n", err)
		return exitCodeError
	}

	return exitCodeOK
}

func executeWithPrevious(ctx context.Context, cfg *cliConfig, gen bgpsieve.Generator, prev *previousOutput, stdout, stderr io.Writer) int {

	var buf bytes.Buffer
	res, err := gen.Generate(ctx, &cfg.request, &buf)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", err)
		return exitCodeForError(cfg.compat, err)
	}

	logRPKIDebugStats(stderr, cfg, res)

	if _, err := stdout.Write(buf.Bytes()); err != nil {
		if errors.Is(err, syscall.EPIPE) {
			return exitCodeOK
		}

		_, _ = fmt.Fprintf(stderr, "bgpsieve: write output: %v\n", err)
		return exitCodeError
	}

	if prev.report(stderr, buf.Bytes()) {
		return exitCodeChanged
	}

	return exitCodeOK
}

// warnMalformedVRPs reports the VRP entries a loader skipped, since a
// table missing entries can leave routes NotFound that should be Invalid.
func warnMalformedVRPs(stderr io.Writer, tbl *rpki.Table) {

	meta := tbl.Metadata()
	if meta.Malformed > 0 {
		_, _ = fmt.Fprintf(stderr, "bgpsieve: rpki: skipped %d malformed VRP entries from %s\n", meta.Malformed, meta.Source)
	}
}

func logRPKIDebugStats(stderr io.Writer, cfg *cliConfig, res *bgpsieve.Result) {

	if cfg.debugLevel > 0 && cfg.request.RPKIDropInvalid && res != nil {
		_, _ = fmt.Fprintf(stderr, "bgpsieve: rpki: valid=%d notfound=%d dropped_invalid=%d\n",
			res.Stats.RPKIValid, res.Stats.RPKINotFound, res.Stats.RPKIDroppedInvalid)
	}
}

func buildRegistry(templateDir string) (*format.Registry, error) {

	reg := format.DefaultRegistry()
	if templateDir == "" {
		return reg, nil
	}

	specs, err := format.LoadTemplateDir(templateDir)
	if err != nil {
		return nil, err
	}

	for i := range specs {
		if err := reg.Register(&specs[i]); err != nil {
			return nil, err
		}
	}

	return reg, nil
}

func writeVersion(w io.Writer) {
	_, _ = fmt.Fprintf(w, "bgpsieve version %s\nBased on bgpq3 by Alexandre Snarskii <snar@snar.spb.ru> (2007-2026) with bgpq4 compatibility (https://github.com/bgp/bgpq4)\n", version)
}

func writeUsage(w io.Writer) {

	_, _ = fmt.Fprintf(w, `Usage: bgpsieve [-h host[:port]] [-S sources] [-P|E|G <num>|f <num>|t|z] [-2346ABbDdHJjNnpTUXxsw] [-R len] <OBJECTS>... [EXCEPT <OBJECTS>...]

bgpq3-compatible flags:
  -2          allow routes belonging to AS23456 (transition-as)
  -3          keep 32-bit ASNs in bgpq3 mode (always on in native and bgpq4 modes)
  -4          generate IPv4 filters (default)
  -6          generate IPv6 filters
  -a asn      replacement ASN for empty as-lists (JunOS) / prefix-lists (OpenBGPD)
  -A          aggregate prefix-lists / route-filters
  -b          generate BIRD output
  -B          generate OpenBGPD output (implies -3)
  -D          use asdot notation in as-path (Cisco IOS only)
  -d          increase debugging verbosity (-d, -dd)
  -E          generate extended ACL (Cisco), route-filter (Juniper),
              [ip|ipv6]-prefix-list (Nokia), or prefix-set (OpenBGPD)
  -F fmt      generate output in user-defined format
  -f number   generate input as-path access-list (0 for unanchored first AS)
  -G number   generate output as-path access-list
  -H          hyper-aggregation (supernets only; -H asn is an origin as-list in bgpq4 mode)
  -h host     IRRd host[:port] (default: rr.ntt.net:43; whois.radb.net:43 in bgpq3 mode)
  -I laddr    bind outbound IRRd socket to local address (bgpq3/native)
  -J          generate Juniper JunOS output
  -j          generate JSON output
  -K          generate MikroTik RouterOS v6 output (-K7 for v7 in bgpq4 mode)
  -L depth    limit AS-SET recursion depth (default: unlimited)
  -l name     label for generated list/stanza (default: NN)
  -m len      maximum prefix length (default: 32 IPv4, 128 IPv6)
  -M match    extra match conditions for JunOS route-filters
  -N          generate Nokia SR OS classic CLI output
  -n          generate Nokia SR OS MD-CLI output (-n2 for SR Linux in bgpq4 mode;
              native mode rejects -2 after -n, so use --vendor nokia-srl)
  -P          generate prefix-list (default in bgpq3/native)
  -p          allow private, documentation, and reserved ASNs (and AS23456 in bgpq4 mode)
  -r len      allow more-specific routes from masklen
  -R len      allow more-specific routes up to masklen
  -s          generate sequence numbers in prefix-lists (Cisco IOS / Arista EOS)
  -S sources  comma-separated IRR sources (fallback: IRRD_SOURCES)
  -t          generate as-sets (OpenBGPD/BIRD/JSON; also JunOS in bgpq3/native)
  -T          disable IRRd request pipelining
  -U          generate Huawei VRP output
  -u          generate Huawei XPL output (bgpq4/native)
  -e          generate Arista EOS output (bgpq4/native)
  -W len      max ASNs per line (0 for unlimited)
  -w          validate ASNs against registered routes
  -X          generate Cisco IOS XR output
  -x          generate mixed IPv4/IPv6 prefix filters (bgpq3/native)
  -z          generate Juniper route-filter-list

bgpsieve extensions:
  --compat MODE        select CLI personality: native, bgpq3, or bgpq4 (env: BGPSIEVE_COMPAT)
  --hyper              hyper-aggregation (supernets only, available in all modes)
  --strip-bogons       strip bogon/martian prefixes
  --fail-on-missing    fail when an IRR object is missing or expands to zero entries
  --max-prefixes N     fail if emitted prefix count exceeds N
  --max-asns N         fail if expanded ASN count exceeds N
  --timeout DURATION   overall command deadline (for example, 30s)
  --no-delete          omit leading deletion or replace statement
  --previous FILE      compare output with FILE, report +added/-removed lines, exit 3 if changed
  --rpki-vrps PATH|URL load VRP JSON (rpki-client, Routinator, RIPE) from file or URL
  --rpki-slurm PATH    apply RFC 8416 SLURM local filters and assertions
  --rpki-irr-source    load covering RPKI pseudo-objects (with max-length) from IRRd source RPKI
  --rpki-max-age DUR   reject VRP datasets older than DUR (default: 24h)
  --rpki-max-bytes N   reject VRP or SLURM input larger than N bytes (default: 134217728)
  --rpki-drop-invalid  prune RPKI-Invalid prefixes and cap refinement at what RPKI allows
  --unknown-origin POL policy for origin-unknown prefixes during RPKI pruning (keep, drop, lookup)
  --template-dir DIR   load startup *.tmpl vendor plugins from DIR
  --vendor NAME        select vendor by name (for example, arista, mikrotik7, template:custom)
  --help               display this usage summary
  --version            display version and attribution

Exit codes (native mode):
  0  success (or output unchanged with --previous)
  1  usage, flag, validation, or general error
  2  IRR server unreachable, network error, or --timeout exceeded
  3  output changed compared to --previous FILE
  4  IRR object missing or empty, or RPKI pruned every prefix (--fail-on-missing)
  5  safety cap exceeded (--max-prefixes, --max-asns, or range/payload limit)
  6  RPKI VRP dataset is stale, undated, or dated in the future
  7  RPKI VRP or SLURM input failed to load (unreachable URL, unreadable file, bad JSON)

bgpsieve version %s
Based on bgpq3 by Alexandre Snarskii <snar@snar.spb.ru> (2007-2026) with bgpq4 compatibility (https://github.com/bgp/bgpq4)
`, version)
}
