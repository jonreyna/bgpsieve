// Package expander implements the stateless Internet Routing Registry (IRR)
// object expansion engine for bgpsieve.
//
// Given a [Query] containing AS-SETs, ROUTE-SETs, source-pinned objects
// ("SOURCE::OBJECT"), Autonomous System Numbers, CIDR prefixes, and RPSL
// prefix ranges, [Engine.Expand] classifies inputs, resolves nested AS-SETs
// via server-side (!i<set>,1) or bounded client-side BFS (!i<set>) queries,
// applies case-insensitive stoplists (EXCEPT) and ASN filtering policies,
// optionally validates ASNs against registered routes (-w), and collects raw
// IPv4/IPv6 [radix.Tree] and [asn.Set] results.
//
// Static prefix-only queries never invoke the underlying [irrd.Querier].
//
// Derived from bgpq3 (bgpq_expander.c), originally created by Alexandre
// Snarskii (http://snar.spb.ru/prog/bgpq3/).
package expander
