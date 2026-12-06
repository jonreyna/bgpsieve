package format

// Vendor identifies a target router or output syntax dialect.
type Vendor string

const (
	// VendorCisco selects Cisco IOS syntax (bgpq3 default).
	VendorCisco Vendor = "cisco"
	// VendorCiscoXR selects Cisco IOS XR syntax (-X).
	VendorCiscoXR Vendor = "cisco-xr"
	// VendorJuniper selects Juniper JunOS syntax (-J).
	VendorJuniper Vendor = "juniper"
	// VendorJSON selects JSON output (-j).
	VendorJSON Vendor = "json"
	// VendorBIRD selects BIRD routing daemon syntax (-b).
	VendorBIRD Vendor = "bird"
	// VendorOpenBGPD selects OpenBGPD syntax (-B).
	VendorOpenBGPD Vendor = "openbgpd"
	// VendorFormat selects user-defined -F format string output.
	VendorFormat Vendor = "format"
	// VendorNokia selects Nokia SR OS classic CLI syntax (-N).
	VendorNokia Vendor = "nokia"
	// VendorNokiaMD selects Nokia SR OS MD-CLI syntax (-n).
	VendorNokiaMD Vendor = "nokia-md"
	// VendorHuawei selects Huawei VRP syntax (-U).
	VendorHuawei Vendor = "huawei"
	// VendorHuaweiXPL selects Huawei XPL syntax (-u, bgpq4).
	VendorHuaweiXPL Vendor = "huawei-xpl"
	// VendorArista selects Arista EOS syntax (-e, bgpq4).
	VendorArista Vendor = "arista"
	// VendorMikroTik6 selects MikroTik RouterOS v6 syntax (-K, bgpq4).
	VendorMikroTik6 Vendor = "mikrotik6"
	// VendorMikroTik7 selects MikroTik RouterOS v7 syntax (-K7, bgpq4).
	VendorMikroTik7 Vendor = "mikrotik7"
	// VendorNokiaSRL selects Nokia SR Linux syntax (-n2, bgpq4).
	VendorNokiaSRL Vendor = "nokia-srl"
)
