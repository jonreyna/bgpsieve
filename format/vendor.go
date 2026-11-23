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
)
