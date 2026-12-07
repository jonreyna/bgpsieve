package format

import (
	"fmt"
	"strings"

	"github.com/jonreyna/bgpsieve/asn"
)

// DefaultName is the default policy/list name used when [Options.Name] is empty,
// matching bgpq3's default "NN".
const DefaultName = "NN"

// Options controls vendor rendering behavior for [Interface.Format].
type Options struct {
	// Generation selects the policy construct to render. Empty defaults to
	// [GenPrefixList].
	Generation Generation
	// Name is the generated list, set, or policy-statement name. Empty defaults
	// to [DefaultName] ("NN"). For Juniper [GenEACL], "Policy/Term" splits into
	// policy-statement and term names. Renderers reject a Name that
	// [ValidateName] refuses.
	Name string
	// IPv6 indicates that the primary address family is IPv6 (used for empty
	// fallbacks and ip/ipv6 headers when MixedAF is false).
	IPv6 bool
	// MixedAF renders both V4 and V6 prefix trees together (matching bgpq3 -x).
	MixedAF bool
	// ASNumber is the peer ASN for [GenASPath] (-f) or [GenOASPath] (-G), or the
	// replacement/deny ASN for empty OpenBGPD prefix-lists and Juniper as-lists
	// (-a).
	ASNumber asn.ASN
	// ASWidth sets the maximum number of ASNs rendered per line (-W).
	// When ASWidth > 0, that width is used; when ASWidth == 0 and ASWidthSet is
	// true, lines are unlimited (-W 0); otherwise the vendor's default width is
	// used.
	ASWidth int
	// ASWidthSet distinguishes an explicit ASWidth == 0 (unlimited, -W 0) from
	// an unset field (use vendor default).
	ASWidthSet bool
	// ASDot formats 32-bit ASNs in Cisco RFC 5396 asdot notation (-D).
	ASDot bool
	// Sequence emits Cisco IOS prefix-list sequence numbers (-s).
	Sequence bool
	// Match supplies extra match conditions for Juniper route-filters (-M).
	// Call [UnescapeMatch] to interpret bgpq3 backslash escapes (\n, \r, \t, \\).
	// Renderers reject a Match that [ValidateMatch] refuses.
	Match string
	// CustomFormat supplies the user-defined format pattern for [VendorFormat] (-F).
	CustomFormat string
	// EscapeJSONSlash escapes '/' as '\/' inside JSON prefix strings for exact
	// byte-for-byte compatibility with legacy C bgpq3 JSON output.
	EscapeJSONSlash bool
	// NokiaOASPathOmitCommit omits the trailing "exit\ncommit\n" lines in Nokia
	// SR OS classic [GenOASPath] output for legacy C bgpq3 parity.
	NokiaOASPathOmitCommit bool
	// NoDelete omits leading deletion or replace statements (such as
	// "no ip prefix-list", "undo ip ip-prefix", "delete prefix-list", or
	// Juniper "replace:") when supported by the vendor formatter.
	NoDelete bool
	// Bgpq4Format selects bgpq4 formatting details where bgpq4 intentionally
	// differs from bgpq3 (such as multiline BIRD AS-sets and 1-space Cisco
	// IOS XR prefix-set indentation), and keeps bgpq4 1.17's stray comma after
	// the Huawei XPL as-path-list name.
	Bgpq4Format bool
	// AllowMatchDelimiters lets Match hold newlines, carriage returns, braces,
	// semicolons, and comment starts, so it can add several Juniper conditions.
	// Leave it off when Match comes from someone who shouldn't write router
	// config, since these characters can close the term, add statements of
	// their own, or hide the config after them.
	AllowMatchDelimiters bool
	// Bgpq3Format reproduces C bgpq3 output where bgpsieve's own output is
	// safer: with -f 0, Cisco IOS and Arista EOS AS-path lists use bgpq3's
	// "^.*(...)$" regex, which also matches origins that only end in a listed
	// ASN (so AS1100 matches a list holding AS100).
	Bgpq3Format bool
}

// UnescapeMatch interprets bgpq3's -M escape sequences (\n, \r, \t, \\) and
// returns [ErrInvalidMatchEscape] for any unsupported or trailing escape.
func UnescapeMatch(raw string) (string, error) {

	if !strings.ContainsRune(raw, '\\') {
		return raw, nil
	}

	var second strings.Builder
	second.Grow(len(raw))

	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			second.WriteByte(raw[i])
			continue
		}

		if i+1 >= len(raw) {
			return "", fmt.Errorf("%w: trailing backslash in %q", ErrInvalidMatchEscape, raw)
		}

		i++
		switch raw[i] {
		case 'n':
			second.WriteByte('\n')

		case 'r':
			second.WriteByte('\r')

		case 't':
			second.WriteByte('\t')

		case '\\':
			second.WriteByte('\\')

		default:
			return "", fmt.Errorf("%w: unsupported escape \\%c in %q", ErrInvalidMatchEscape, raw[i], raw)
		}
	}

	return second.String(), nil
}

// normalizeOptions fills in defaults and checks Name and Match, which every
// renderer writes into config verbatim.
func normalizeOptions(opts *Options) (Options, error) {

	var options Options
	if opts != nil {
		options = *opts
	}

	if options.Generation == "" {
		options.Generation = GenPrefixList
	}

	if options.Name == "" {
		options.Name = DefaultName
	}

	if err := ValidateName(options.Name); err != nil {
		return Options{}, err
	}

	if err := ValidateMatch(options.Match, options.AllowMatchDelimiters); err != nil {
		return Options{}, err
	}

	return options, nil
}

func effectiveASWidth(opts *Options, defaultWidth int) int {

	if opts.ASWidth > 0 {
		return opts.ASWidth
	}

	if opts.ASWidthSet {
		return 0
	}

	return defaultWidth
}
