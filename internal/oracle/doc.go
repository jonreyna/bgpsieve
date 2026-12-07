// Package oracle contains differential test harnesses comparing the Go
// bgpsieve CLI against reference C bgpq3 v0.1.38, bgpq4 1.17, and Debian
// stable bgpq4 1.12 binaries, along with deterministic pairwise flag tests,
// downstream consumer harnesses (ARouteServer, Peering Manager, IXP Manager),
// and documented deviation checks.
//
// Oracle binaries are built into .cache/bin/ via scripts/build-c-bgpq3.sh and
// scripts/build-c-bgpq4.sh and passed via BGPQ3_BIN, BGPQ4_BIN, and
// BGPQ4_112_BIN; tests skip cleanly when an oracle binary is not provided.
package oracle
