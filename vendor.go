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
	// VendorHuaweiXPL selects Huawei XPL syntax (-u, bgpq4).
	VendorHuaweiXPL = format.VendorHuaweiXPL
	// VendorArista selects Arista EOS syntax (-e, bgpq4).
	VendorArista = format.VendorArista
	// VendorMikroTik6 selects MikroTik RouterOS v6 syntax (-K, bgpq4).
	VendorMikroTik6 = format.VendorMikroTik6
	// VendorMikroTik7 selects MikroTik RouterOS v7 syntax (-K7, bgpq4).
	VendorMikroTik7 = format.VendorMikroTik7
	// VendorNokiaSRL selects Nokia SR Linux syntax (-n2, bgpq4).
	VendorNokiaSRL = format.VendorNokiaSRL
)
