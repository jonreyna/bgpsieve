// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

// Package radix implements a compressed binary Patricia radix tree ([Tree])
// for IPv4 and IPv6 prefixes backed by [net/netip.Prefix], together with
// RADB-compatible prefix parsing ([ParsePrefix]), bounded RPSL prefix-range
// expansion ([ExpandRange]), exact prefix-list aggregation ([Tree.Aggregate]),
// supernet hyperaggregation ([Tree.HyperAggregate]), length refinement
// ([Tree.Refine], [Tree.RefineLow]), and martian/bogon filtering
// ([Tree.StripBogons]).
//
// Derived from bgpq3 by Alexandre Snarskii (http://snar.spb.ru/prog/bgpq3/).
package radix
