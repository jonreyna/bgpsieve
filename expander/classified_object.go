package expander

import (
	"fmt"
	"strings"

	"github.com/jonreyna/bgpsieve/asn"
)

type objectKind uint8

const (
	kindASSet objectKind = iota + 1
	kindRouteSet
	kindASN
	kindPrefix
	kindPrefixRange
)

type classifiedObject struct {
	kind   objectKind
	source string
	name   string
	asNum  asn.ASN
}

func classifyObject(raw string) (classifiedObject, error) {

	if hasDisallowedChars(raw) {
		return classifiedObject{}, fmt.Errorf("%w: %q", ErrInvalidObject, raw)
	}

	source, obj, pinned, err := splitPinnedSource(raw)
	if err != nil {
		return classifiedObject{}, err
	}

	if hasPrefixFold(obj, "AS-") {
		if len(obj) == 3 {
			return classifiedObject{}, fmt.Errorf("%w: %q", ErrInvalidObject, raw)
		}

		return classifiedObject{kind: kindASSet, source: source, name: obj}, nil
	}

	if hasPrefixFold(obj, "RS-") {
		if len(obj) == 3 {
			return classifiedObject{}, fmt.Errorf("%w: %q", ErrInvalidObject, raw)
		}

		return classifiedObject{kind: kindRouteSet, source: source, name: obj}, nil
	}

	if hasPrefixFold(obj, "AS") {
		return classifyASObject(raw, source, obj)
	}

	if pinned {
		return classifiedObject{}, fmt.Errorf("%w: cannot source-pin %q", ErrInvalidObject, raw)
	}

	if strings.ContainsRune(obj, '^') {
		return classifiedObject{kind: kindPrefixRange, name: obj}, nil
	}

	return classifiedObject{kind: kindPrefix, name: obj}, nil
}

func classifyASObject(raw, source, obj string) (classifiedObject, error) {

	if _, sub, hasColon := strings.Cut(obj, ":"); hasColon {
		if hasPrefixFold(sub, "AS-") && len(sub) > 3 {
			return classifiedObject{kind: kindASSet, source: source, name: obj}, nil
		}

		if hasPrefixFold(sub, "RS-") && len(sub) > 3 {
			return classifiedObject{kind: kindRouteSet, source: source, name: obj}, nil
		}

		return classifiedObject{}, fmt.Errorf("%w: unknown sub-AS object %q", ErrInvalidObject, raw)
	}

	a, err := asn.Parse(obj)
	if err != nil || a == 0 {
		return classifiedObject{}, fmt.Errorf("%w: %q", ErrInvalidObject, raw)
	}

	return classifiedObject{kind: kindASN, source: source, name: obj, asNum: a}, nil
}

func splitPinnedSource(raw string) (source, obj string, pinned bool, err error) {

	lhs, rhs, hasDoubleColon := strings.Cut(raw, "::")
	if !hasDoubleColon {
		return "", raw, false, nil
	}

	// IRR objects after "::" start with AS or RS; 'S' is non-hex so this
	// never collides with compressed IPv6 prefixes such as "2001:db8::/32".
	if hasPrefixFold(rhs, "AS") || hasPrefixFold(rhs, "RS") {
		if !isValidSourceToken(lhs) {
			return "", "", false, fmt.Errorf("%w: invalid pinned source in %q", ErrInvalidObject, raw)
		}

		return strings.ToUpper(lhs), rhs, true, nil
	}

	if lhs != "" && hasNonHexASCIILetter(lhs) {
		return "", "", false, fmt.Errorf("%w: invalid source-pinned object %q", ErrInvalidObject, raw)
	}

	return "", raw, false, nil
}

func isValidSourceToken(s string) bool {

	if s == "" {
		return false
	}

	for i := range len(s) {
		c := s[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if !isLetter && !isDigit && c != '-' && c != '_' {
			return false
		}
	}

	return true
}

func hasNonHexASCIILetter(s string) bool {

	for i := range len(s) {
		c := s[i]
		if (c >= 'G' && c <= 'Z') || (c >= 'g' && c <= 'z') {
			return true
		}
	}

	return false
}

func hasDisallowedChars(s string) bool {

	if s == "" {
		return true
	}

	for i := range len(s) {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}

	return false
}

func isSubSetToken(tok string) bool {

	if tok == "" || strings.ContainsRune(tok, '/') {
		return false
	}

	if hasPrefixFold(tok, "AS-") {
		return len(tok) > 3
	}

	// Hierarchical RPSL AS-SETs take the form AS<num>:AS-<name> (or chained segments).
	if idx := strings.IndexByte(tok, ':'); idx > 0 {
		prefix := tok[:idx]
		rest := tok[idx+1:]
		if !hasPrefixFold(prefix, "AS") || !isAllDigits(prefix[2:]) {
			return false
		}

		return hasPrefixFold(rest, "AS-") && len(rest) > 3
	}

	return false
}

func isAllDigits(s string) bool {

	if s == "" {
		return false
	}

	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}
