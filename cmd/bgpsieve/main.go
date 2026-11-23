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

	clientOpts := []irrd.ClientOption{
		irrd.WithIdentify("bgpsieve/" + version),
	}

	if cfg.localAddr != "" {
		clientOpts = append(clientOpts, irrd.WithLocalAddr(cfg.localAddr))
	}

	client := irrd.NewClient(cfg.request.Addr, clientOpts...)
	defer func() {
		if closeErr := client.Close(); closeErr != nil && cfg.debugLevel > 0 {
			_, _ = fmt.Fprintf(stderr, "bgpsieve: close irrd client: %v\n", closeErr)
		}
	}()

	exp := bgpsieve.NewExpander(client)
	if cfg.debugLevel > 0 {
		level := slog.LevelInfo
		if cfg.debugLevel >= 2 {
			level = slog.LevelDebug
		}

		logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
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
	_, _ = fmt.Fprintf(w, "bgpsieve version %s\nBased on bgpq3 by Alexandre Snarskii <snar@snar.spb.ru> (2007-2026)\n", version)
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
  -h host     IRRd host[:port] (default: whois.radb.net:43)
  -I laddr    bind outbound IRRd socket to local address
  -J          generate Juniper JunOS output
  -j          generate JSON output
  -L depth    limit AS-SET recursion depth (default: unlimited)
  -l name     label for generated list/stanza (default: NN)
  -m len      maximum prefix length (default: 32 IPv4, 128 IPv6)
  -M match    extra match conditions for JunOS route-filters
  -N          generate Nokia SR OS classic CLI output
  -n          generate Nokia SR OS MD-CLI output
  -P          generate prefix-list (default)
  -p          allow private, documentation, and reserved ASNs
  -r len      allow more-specific routes from masklen
  -R len      allow more-specific routes up to masklen
  -s          generate sequence numbers in prefix-lists (Cisco IOS only)
  -S sources  comma-separated IRR sources (fallback: IRRD_SOURCES)
  -t          generate as-sets (OpenBGPD/BIRD/JSON) or as-list-groups (JunOS)
  -T          disable IRRd request pipelining
  -U          generate Huawei VRP output
  -W len      max ASNs per line (0 for unlimited)
  -w          validate ASNs against registered routes
  -X          generate Cisco IOS XR output
  -x          generate mixed IPv4/IPv6 prefix filters
  -z          generate Juniper route-filter-list

bgpsieve extensions:
  --strip-bogons       strip bogon/martian prefixes
  --max-prefixes N     fail if emitted prefix count exceeds N
  --template-dir DIR   load startup *.tmpl vendor plugins from DIR
  --vendor NAME        select vendor by name (for example, template:arista)
  --help               display this usage summary
  --version            display version and attribution

bgpsieve version %s
Based on bgpq3 by Alexandre Snarskii <snar@snar.spb.ru> (2007-2026)
`, version)
}
