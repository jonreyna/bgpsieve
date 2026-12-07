package irrdtest

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

var errRouteObjectIncomplete = errors.New("route object incomplete")

// routeObject is one RPSL route or route6 object registered with
// [Server.SetRouteObject].
type routeObject struct {
	// source is the upper-case IRR source the object belongs to.
	source string
	// class is "ROUTE" or "ROUTE6".
	class string
	// prefix is the object's masked route or route6 prefix.
	prefix netip.Prefix
	// origin is the upper-case origin attribute, such as "AS100".
	origin string
	// tokens is the object's text split on whitespace, the way clients
	// tokenize an 'A' payload.
	tokens []string
}

// parseRouteObject reads the class, prefix and origin from an RPSL route or
// route6 object.
func parseRouteObject(source, rpsl string) (routeObject, error) {

	obj := routeObject{
		source: strings.ToUpper(strings.TrimSpace(source)),
		tokens: strings.Fields(rpsl),
	}

	for line := range strings.SplitSeq(rpsl, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}

		val = strings.TrimSpace(val)
		switch lookupKey := strings.ToUpper(strings.TrimSpace(key)); lookupKey {
		case "ROUTE", "ROUTE6":
			prefix, err := netip.ParsePrefix(val)
			if err != nil {
				return routeObject{}, fmt.Errorf("parse route object: %w", err)
			}

			obj.class = lookupKey
			obj.prefix = prefix.Masked()

		case "ORIGIN":
			obj.origin = strings.ToUpper(val)
		}
	}

	if obj.class == "" || obj.origin == "" {
		return routeObject{}, fmt.Errorf("parse route object: %w: needs route or route6 and origin", errRouteObjectIncomplete)
	}

	return obj, nil
}

// key returns the object's primary key as IRRd 4 builds it: the prefix and
// the origin together, such as "192.0.2.0/24AS100".
func (route *routeObject) key() string { return strings.ToUpper(route.prefix.String()) + route.origin }

// covers reports whether the object's prefix equals or contains p.
func (route *routeObject) covers(p netip.Prefix) bool {
	return route.prefix.Addr().Is4() == p.Addr().Is4() &&
		route.prefix.Bits() <= p.Bits() &&
		route.prefix.Contains(p.Addr())
}

// inSources reports whether the object belongs to one of activeSources, or
// whether no source filter is active.
func (route *routeObject) inSources(activeSources []string) bool {
	return len(activeSources) == 0 || slices.Contains(activeSources, route.source)
}
