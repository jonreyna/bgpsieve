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
// # Supported Vendors
//
// Built-in formatters target Cisco IOS, Cisco IOS XR, Juniper JunOS, JSON,
// BIRD, OpenBGPD, Nokia SR OS (classic and MD-CLI), Huawei VRP, and
// user-defined format strings.
package bgpsieve
