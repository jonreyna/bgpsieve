// Package bgpsieve generates BGP routing policy filters (prefix-lists, extended
// access-lists, route-filters, route-filter-lists, AS-path filters, and AS-sets)
// from Internet Routing Registry (IRR) data.
//
// This package is an idiomatic, concurrency-safe Go implementation derived from
// and drop-in compatible with bgpq3, originally created by Alexandre Snarskii
// (http://snar.spb.ru/prog/bgpq3/). Unlike the original C utility, all
// operations are stateless, context-aware, and safe for concurrent invocation
// inside long-running HTTP services.
//
// # Architecture
//
// A generation workflow composes three minimal 1-method stage interfaces:
//
//  1. Validate a [Request] via [Request.Validate] (data-driven from [format.VendorSpec]).
//  2. Expand IRR objects into an immutable [RawResult] via [Expander].
//  3. Clone and transform prefixes (bogon stripping, refine, aggregate,
//     hyperaggregate, and TCAM prefix caps) via [Transformer].
//  4. Stream the resulting [Result] into vendor syntax via [Renderer].
//
// End-to-end callers can use [Generator] (composed from the three stages via
// [NewGenerator]). Resource teardown uses stdlib [io.Closer] on the IRRd
// client or pool owned by the caller.
//
// # Supported Vendors
//
// Built-in formatters target Cisco IOS, Cisco IOS XR, Juniper JunOS, JSON,
// BIRD, OpenBGPD, Nokia SR OS (classic and MD-CLI), Huawei VRP, and
// user-defined format strings.
package bgpsieve
