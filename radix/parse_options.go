// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2007-2026 Alexandre Snarskii <snar@snar.spb.ru> (original bgpq3)
// Copyright (c) 2026 Jon Reyna (Go port)

package radix

// ParseOptions controls prefix and prefix-range parsing behavior.
type ParseOptions struct {
	// CompatClampMasklen clamps out-of-range mask lengths (such as /33 for IPv4
	// or negative lengths) to the host mask (/32 or /128) for legacy bgpq3
	// compatibility instead of returning [ErrInvalidPrefix].
	CompatClampMasklen bool
}
