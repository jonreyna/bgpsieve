package format

import (
	"iter"

	"github.com/jonreyna/bgpsieve/asn"
)

// ASNRange represents a contiguous inclusive range [First, Last] of Autonomous
// System Numbers. When First == Last, the range represents a single ASN.
type ASNRange struct {
	// First is the lowest ASN in the contiguous range.
	First asn.ASN
	// Last is the highest ASN in the contiguous range (equal to First for a
	// single ASN).
	Last asn.ASN
}

// String formats r as "<First>" when First == Last, or "<First>-<Last>" for a
// multi-ASN range.
func (asnRange ASNRange) String() string {

	if asnRange.First == asnRange.Last {
		return asnRange.First.FormatAsplain()
	}

	return asnRange.First.FormatAsplain() + "-" + asnRange.Last.FormatAsplain()
}

// CollapseASNRanges collapses a strictly ascending sequence of ASNs (such as
// [asn.Set.All]) into contiguous [ASNRange] intervals.
func CollapseASNRanges(seq iter.Seq[asn.ASN]) []ASNRange {

	if seq == nil {
		return nil
	}

	var out []ASNRange
	for first := range seq {
		n := len(out)
		if n > 0 && first == out[n-1].Last+1 {
			out[n-1].Last = first
			continue
		}

		out = append(out, ASNRange{First: first, Last: first})
	}

	return out
}
