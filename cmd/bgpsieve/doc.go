// Command bgpsieve is a drop-in bgpq3 and bgpq4 compatible CLI that generates
// BGP routing policy filters from Internet Routing Registry (IRR) data.
//
// Usage:
//
//	bgpsieve [-h host[:port]] [-S sources] [-P|E|G <num>|f <num>|t|z]
//	         [-2346ABbDdHJjNnpTUXxsw] [-R len] <OBJECTS>... [EXCEPT <OBJECTS>...]
//
// Personalities are selected by --compat (native, bgpq3, bgpq4), then the
// BGPSIEVE_COMPAT environment variable, then argv[0] basename (bgpq3 or bgpq4).
// Run bgpsieve --help for the full list of bgpq3/bgpq4 flags, vendor selectors
// (--vendor, --template-dir), RPKI pruning flags (--rpki-*), and safety caps
// (--fail-on-missing, --max-prefixes, --max-asns, --timeout, --previous).
//
// Exit codes in native mode:
//   - 0: success (or unchanged output when --previous is set)
//   - 1: usage, validation, or general error
//   - 2: IRR server unreachable, network error, or --timeout deadline exceeded
//   - 3: output changed compared to --previous FILE
//   - 4: IRR object missing or expanded to an empty result, including when RPKI
//     pruning dropped every prefix (--fail-on-missing)
//   - 5: safety cap exceeded (--max-prefixes, --max-asns, or range/payload limit)
//   - 6: RPKI VRP dataset is stale, undated, or dated in the future
//   - 7: RPKI VRP or SLURM input failed to load (unreachable URL, unreadable
//     file, or invalid JSON)
//
// Derived from bgpq3, originally created by Alexandre Snarskii
// (http://snar.spb.ru/prog/bgpq3/), with bgpq4 compatibility.
package main
