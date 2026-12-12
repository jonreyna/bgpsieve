package bgpsieve

import "github.com/jonreyna/bgpsieve/rpki"

// TransformOptions controls post-expansion prefix tree transformations applied
// by [Transformer.Transform].
type TransformOptions struct {
	// StripBogons removes RFC 1918/6598/documentation/default martian prefixes
	// before refinement and aggregation.
	StripBogons bool
	// RPKITable provides the immutable VRP table used when RPKIDropInvalid is
	// enabled.
	RPKITable *rpki.Table
	// RPKIDropInvalid prunes (prefix, origin) pairs that validate as
	// [rpki.Invalid] under RFC 6811 after bogon stripping and before refinement
	// and aggregation. A prefix is removed only when all of its origins are
	// Invalid.
	RPKIDropInvalid bool
	// UnknownOriginPolicy controls how RPKI pruning treats prefixes with no
	// known origin ASN (empty or [UnknownOriginKeep], [UnknownOriginDrop], or
	// [UnknownOriginLookup]).
	UnknownOriginPolicy UnknownOriginPolicy
	// Compat preserves legacy refinement behavior only for explicit bgpq3
	// and bgpq4 modes without pruning. The zero value uses native bounds.
	Compat Compat
	// RefineLow raises the minimum accepted mask length (-r).
	RefineLow uint8
	// RefineHigh sets the maximum accepted mask length for more-specifics (-R).
	RefineHigh uint8
	// Aggregate performs exact mathematical prefix aggregation (-A).
	Aggregate bool
	// HyperAggregate keeps only top-level supernets (-H, implies Aggregate).
	HyperAggregate bool
	// MaxPrefixes hard-fails with [ErrPrefixLimitExceeded] if the final emitted
	// prefix count exceeds this router TCAM threshold. Zero disables the cap.
	MaxPrefixes int
}
