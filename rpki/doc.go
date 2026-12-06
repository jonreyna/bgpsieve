// Package rpki implements RFC 6811 Route Origin Validation (ROV) with zero
// third-party dependencies.
//
// It loads Validated ROA Payloads (VRPs) from validator JSON exports
// (rpki-client -j, Routinator json and jsonext, and legacy RIPE validator
// JSON), applies RFC 8416 SLURM local filters and assertions, parses IRRd 4
// RPKI pseudo-objects including max-length, and evaluates (prefix, origin ASN)
// pairs against an immutable, concurrency-safe prefix trie.
package rpki
