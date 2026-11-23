// Package format provides stateless, concurrency-safe BGP routing policy
// formatters for all 10 bgpq3 output dialects (Cisco IOS, Cisco IOS XR,
// Juniper JunOS, JSON, BIRD, OpenBGPD, Nokia SR OS Classic, Nokia SR OS
// MD-CLI, Huawei VRP, and user-defined -F format strings), plus a startup-only
// text/template vendor plugin loader.
//
// Each built-in or plugin vendor pairs a minimal 1-method [Interface] with
// static [VendorSpec] capability metadata registered in a [Registry].
// All formatting state is local to each [Interface.Format] call with zero
// package-level mutable state.
//
// Derived from bgpq3 (bgpq3_printer.c and sx_prefix.c), originally created by
// Alexandre Snarskii (http://snar.spb.ru/prog/bgpq3/).
package format
