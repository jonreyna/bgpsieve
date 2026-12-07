package rpki

import (
	"net/netip"
	"strconv"
	"strings"
)

const (
	rpslKeyRoute  = "route"
	rpslKeyRoute6 = "route6"
)

type rpslStanza struct {
	started   bool
	prefix    string
	origin    string
	maxLength string
	hasMaxLen bool
}

func (stanza *rpslStanza) applyField(key, val string) bool {

	switch key {
	case rpslKeyRoute, rpslKeyRoute6:
		stanza.started = true
		stanza.prefix = val
		return true

	case "origin":
		stanza.started = true
		stanza.origin = val
		return true

	case "max-length":
		stanza.started = true
		stanza.maxLength = val
		stanza.hasMaxLen = true
		return true

	default:
		return false
	}
}

func (stanza *rpslStanza) toVRP() (VRP, bool) {

	prefix, err := netip.ParsePrefix(strings.TrimSpace(stanza.prefix))
	if err != nil {
		return VRP{}, false
	}

	asnVal, ok := parseASNString(stanza.origin)
	if !ok {
		return VRP{}, false
	}

	var maxLen uint8
	if stanza.hasMaxLen {
		parsed, parseErr := strconv.Atoi(strings.TrimSpace(stanza.maxLength))
		if parseErr != nil || parsed < 0 || parsed > 128 || (parsed == 0 && prefix.Bits() > 0) {
			return VRP{}, false
		}

		maxLen = uint8(parsed)
	}

	return (VRP{
		Prefix:    prefix,
		MaxLength: maxLen,
		ASN:       asnVal,
		TA:        "RPKI",
	}).Normalize()
}
