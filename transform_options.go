package bgpsieve

// TransformOptions controls post-expansion prefix tree transformations applied
// by [Transformer.Transform].
type TransformOptions struct {
	// StripBogons removes RFC 1918/6598/documentation/default martian prefixes
	// before refinement and aggregation.
	StripBogons bool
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
