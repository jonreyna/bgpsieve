// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package radix

import "errors"

var (
	// ErrInvalidPrefix indicates that a string is not a valid IPv4 or IPv6 CIDR
	// prefix or bare IP address.
	ErrInvalidPrefix = errors.New("invalid prefix")

	// ErrInvalidRange indicates that an RPSL prefix-range expression (^) is
	// syntactically invalid or has out-of-bounds length limits.
	ErrInvalidRange = errors.New("invalid prefix range")

	// ErrRangeTooLarge indicates that expanding an RPSL prefix-range expression
	// would exceed the configured maximum prefix cardinality.
	ErrRangeTooLarge = errors.New("prefix range expansion exceeds limit")

	// ErrFamilyMismatch indicates that a prefix's address family does not match
	// the target radix tree's address family.
	ErrFamilyMismatch = errors.New("prefix address family mismatch")
)
