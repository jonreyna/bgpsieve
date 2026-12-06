package main

import (
	"bufio"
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

	if err := cfg.request.Validate(reg); err != nil {
		_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", err)
		return 1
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

	gen := bgpsieve.NewGenerator(exp, bgpsieve.DefaultTransformer(), bgpsieve.NewRenderer(reg), reg)

	bw := bufio.NewWriterSize(stdout, 64*1024)
	if _, err := gen.Generate(ctx, &cfg.request, bw); err != nil {
		if errors.Is(err, syscall.EPIPE) {
			return 0
		}

		_, _ = fmt.Fprintf(stderr, "bgpsieve: %v\n", err)
		return 1
	}

	if err := bw.Flush(); err != nil {
		if errors.Is(err, syscall.EPIPE) {
			return 0
		}

		_, _ = fmt.Fprintf(stderr, "bgpsieve: write output: %v\n", err)
		return 1
	}

	return 0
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
  -3          assume target device is 32-bit ASN safe
  -4          generate IPv4 filters (default)
  -6          generate IPv6 filters
  -a asn      replacement ASN for empty as-lists (JunOS) / prefix-lists (OpenBGPD)
  -A          aggregate prefix-lists / route-filters
  -b          generate BIRD output
  -B          generate OpenBGPD output (implicitly enables -3)
  -D          use asdot notation in as-path (Cisco IOS only)
  -d          increase debugging verbosity (-d, -dd)
  -E          generate extended ACL (Cisco), route-filter (Juniper),
              [ip|ipv6]-prefix-list (Nokia), or prefix-set (OpenBGPD)
  -F fmt      generate output in user-defined format
  -f number   generate input as-path access-list (0 for unanchored first AS)
  -G number   generate output as-path access-list
  -H          hyper-aggregation (supernets only)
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
  -n          generate Nokia SR OS MD-CLI output (-n2 for SR Linux in bgpq4 mode)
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
  --max-prefixes N     fail if emitted prefix count exceeds N
  --template-dir DIR   load startup *.tmpl vendor plugins from DIR
  --vendor NAME        select vendor by name (for example, arista, mikrotik7, template:custom)
  --help               display this usage summary
  --version            display version and attribution

bgpsieve version %s
Based on bgpq3 by Alexandre Snarskii <snar@snar.spb.ru> (2007-2026) with bgpq4 compatibility (https://github.com/bgp/bgpq4)
`, version)
}
