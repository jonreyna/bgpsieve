// Package bgpsieve generates BGP routing policy filters (prefix-lists, extended
// access-lists, route-filters, route-filter-lists, AS-path filters, and AS-sets)
// from Internet Routing Registry (IRR) data.
//
// This package is an idiomatic, concurrency-safe Go implementation derived from
// and drop-in compatible with bgpq3, originally created by Alexandre Snarskii
// (http://snar.spb.ru/prog/bgpq3/), and with bgpq4. Unlike the original C
// utilities, all operations are stateless, context-aware, and safe for
// concurrent invocation inside long-running HTTP services.
//
// # Architecture
//
// A generation workflow composes three minimal 1-method stage interfaces:
//
//  1. Validate a [Request] via [Request.Validate] (data-driven from [format.VendorSpec]).
//  2. Expand IRR objects into an immutable [RawResult] via [Expander].
//  3. Clone and transform prefixes via [Transformer]: bogon stripping, RPKI
//     pruning, refine, aggregate, hyperaggregate, and prefix caps.
//  4. Stream the resulting [Result] into vendor syntax via [Renderer].
//
// End-to-end callers can use [Generator] (composed from the three stages via
// [NewGenerator]). Resource teardown uses stdlib [io.Closer] on the IRRd
// client or pool owned by the caller.
//
// # RPKI Pruning
//
// With [Request.RPKIDropInvalid] and an [rpki.Table] in [Request.RPKITable],
// the transform stage drops prefixes that RFC 6811 route origin validation
// finds Invalid for their IRR origin, before refinement and aggregation, and
// caps -R and -r refinement at the longest length RPKI allows for each prefix.
// [Request.UnknownOriginPolicy] decides what happens to prefixes whose origin
// isn't known. Package rpki loads validator VRP JSON, RFC 8416 SLURM files,
// and IRRd RPKI pseudo-objects.
//
// # Compatibility Modes
//
// [Request.Compat] selects bgpsieve's own behavior ([CompatNative], also the
// zero value) or byte-for-byte parity with C bgpq3 ([CompatBgpq3]) or bgpq4
// 1.17 ([CompatBgpq4]). Native mode keeps 32-bit ASNs and fixes a few C
// regular expressions; docs/DEVIATIONS.md lists every difference.
//
// # Supported Vendors
//
// Built-in formatters target Cisco IOS, Cisco IOS XR, Arista EOS, Juniper
// JunOS, JSON, BIRD, OpenBGPD, Nokia SR OS (classic and MD-CLI), Nokia SR
// Linux, Huawei VRP, Huawei XPL, MikroTik RouterOS (v6 and v7), and
// user-defined format strings. Package format also loads extra vendors from
// Go templates.
package bgpsieve
