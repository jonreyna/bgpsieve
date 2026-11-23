package bgpsieve

import "github.com/jonreyna/bgpsieve/format"

// Vendor identifies a target router or output syntax dialect.
type Vendor = format.Vendor

const (
	// VendorCisco selects Cisco IOS syntax (bgpq3 default).
	VendorCisco = format.VendorCisco
	// VendorCiscoXR selects Cisco IOS XR syntax (-X).
	VendorCiscoXR = format.VendorCiscoXR
	// VendorJuniper selects Juniper JunOS syntax (-J).
	VendorJuniper = format.VendorJuniper
	// VendorJSON selects JSON output (-j).
	VendorJSON = format.VendorJSON
	// VendorBIRD selects BIRD routing daemon syntax (-b).
	VendorBIRD = format.VendorBIRD
	// VendorOpenBGPD selects OpenBGPD syntax (-B).
	VendorOpenBGPD = format.VendorOpenBGPD
	// VendorFormat selects user-defined -F format string output.
	VendorFormat = format.VendorFormat
	// VendorNokia selects Nokia SR OS classic CLI syntax (-N).
	VendorNokia = format.VendorNokia
	// VendorNokiaMD selects Nokia SR OS MD-CLI syntax (-n).
	VendorNokiaMD = format.VendorNokiaMD
	// VendorHuawei selects Huawei VRP syntax (-U).
	VendorHuawei = format.VendorHuawei
)
