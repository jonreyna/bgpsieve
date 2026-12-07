package bgpsieve

// Compat selects the command-line and validation compatibility personality.
type Compat string

const (
	// CompatNative selects bgpsieve's native personality (all bgpq3 and bgpq4
	// renderers plus bgpsieve extensions, defaulting to rr.ntt.net).
	CompatNative Compat = "native"
	// CompatBgpq3 selects strict bgpq3 compatibility (whois.radb.net default,
	// -H hyper-aggregation, -2 AS23456, -Jt Juniper as-list-groups).
	CompatBgpq3 Compat = "bgpq3"
	// CompatBgpq4 selects strict bgpq4 1.17 compatibility (rr.ntt.net default,
	// -H <num> JunOS origin as-list, -K7/-n2/-e/-u, -p includes AS23456,
	// 32-bit ASNs always enabled, -AF allowed, IRRd !a/!e enabled).
	CompatBgpq4 Compat = "bgpq4"
)

// IsValid reports whether c is empty or one of the known compatibility modes.
func (compat Compat) IsValid() bool {
	return compat == "" || compat == CompatNative || compat == CompatBgpq3 || compat == CompatBgpq4
}
