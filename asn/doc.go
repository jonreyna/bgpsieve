// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

// Package asn provides 32-bit Autonomous System Number (ASN) parsing,
// RFC 5396 / RFC 6793 formatting, special-use classification (RFC 5398,
// RFC 6996, RFC 7300, RFC 7607), and a memory-compact paged bitset ([Set])
// for fast membership tracking and ascending numeric iteration.
//
// Derived from bgpq3 by Alexandre Snarskii (http://snar.spb.ru/prog/bgpq3/).
package asn
