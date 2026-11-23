package bgpsieve

// AddressFamily selects which IP address families are expanded and rendered.
type AddressFamily string

const (
	// IPv4 selects IPv4-only expansion and rendering (bgpq3 -4, default).
	IPv4 AddressFamily = "ipv4"
	// IPv6 selects IPv6-only expansion and rendering (bgpq3 -6).
	IPv6 AddressFamily = "ipv6"
	// Mixed selects dual-stack IPv4 and IPv6 expansion and rendering (bgpq3 -x).
	Mixed AddressFamily = "mixed"
)
