package rpki

import (
	"net/netip"
	"strconv"
	"strings"
)

type rpslStanza struct {
	started   bool
	prefix    string
	origin    string
	maxLength string
	hasMaxLen bool
}

func (s *rpslStanza) applyField(key, val string) bool {

	switch key {
	case "route", "route6":
		s.started = true
		s.prefix = val
		return true

	case "origin":
		s.started = true
		s.origin = val
		return true

	case "max-length":
		s.started = true
		s.maxLength = val
		s.hasMaxLen = true
		return true

	default:
		return false
	}
}

func (s *rpslStanza) toVRP() (VRP, bool) {

	p, err := netip.ParsePrefix(strings.TrimSpace(s.prefix))
	if err != nil {
		return VRP{}, false
	}

	asnVal, ok := parseASNString(s.origin)
	if !ok {
		return VRP{}, false
	}

	var maxLen uint8
	if s.hasMaxLen {
		parsed, parseErr := strconv.Atoi(strings.TrimSpace(s.maxLength))
		if parseErr != nil || parsed < 0 || parsed > 128 || (parsed == 0 && p.Bits() > 0) {
			return VRP{}, false
		}

		maxLen = uint8(parsed)
	}

	return (VRP{
		Prefix:    p,
		MaxLength: maxLen,
		ASN:       asnVal,
		TA:        "RPKI",
	}).Normalize()
}
