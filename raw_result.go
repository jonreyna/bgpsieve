package bgpsieve

import "github.com/jonreyna/bgpsieve/expand"

// RawResult holds the untransformed IRR expansion output returned by
// [Expander.Expand]. Callers caching raw expansions MUST treat its trees and
// ASN set as immutable; [Transformer.Transform] clones them before mutation.
type RawResult = expand.RawResult
