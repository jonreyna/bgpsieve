package radix

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {

	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("netip.ParsePrefix(%q): %v", s, err)
	}

	return p.Masked()
}

func collectEntries(t *Tree) []Entry {

	var out []Entry
	for e := range t.Entries() {
		out = append(out, e)
	}

	return out
}

func TestParsePrefix(t *testing.T) {

	t.Parallel()

	strictCases := []struct {
		in   string
		want string
	}{
		{"10.11.12.13/24", "10.11.12.0/24"},
		{"192.0.2.0/24", "192.0.2.0/24"},
		{"0.0.0.0/0", "0.0.0.0/0"},
		{"192.0.2.1", "192.0.2.1/32"},
		{"02.51.252.0/22", "2.51.252.0/22"},   // RADB leading zero
		{"010.008.009.000/24", "10.8.9.0/24"}, // decimal, NOT C octal
		{"000.000.000.000/0", "0.0.0.0/0"},
		{"192.0.2.0/24   ", "192.0.2.0/24"}, // trailing spaces
		{"2001:db8::1/32", "2001:db8::/32"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"2620:74:14::/48  \t", "2620:74:14::/48"}, // RADB route6 trailing whitespace
		{"::/0", "::/0"},
	}

	for _, test := range strictCases {
		t.Run("strict_"+test.in, func(t *testing.T) {

			t.Parallel()
			got, err := ParsePrefix(test.in, ParseOptions{})
			if err != nil {
				t.Fatalf("ParsePrefix(%q) error = %v", test.in, err)
			}

			if got.String() != test.want {
				t.Fatalf("ParsePrefix(%q) = %s, want %s", test.in, got, test.want)
			}

			if got != got.Masked() {
				t.Fatalf("ParsePrefix(%q) returned unmasked prefix %s", test.in, got)
			}
		})
	}

	compatCases := []struct {
		in   string
		want string
	}{
		{"10.11.12.13/33", "10.11.12.13/32"},
		{"10.11.12.13/-133", "10.11.12.13/32"},
		{"10.11.12.13/99999999999999999999999", "10.11.12.13/32"},
		{"2001:db8::1/129", "2001:db8::1/128"},
		{"2001:db8::1/-5", "2001:db8::1/128"},
	}

	for _, testCase := range compatCases {
		t.Run("compat_"+testCase.in, func(t *testing.T) {

			t.Parallel()
			if _, err := ParsePrefix(testCase.in, ParseOptions{}); !errors.Is(err, ErrInvalidPrefix) {
				t.Fatalf("strict ParsePrefix(%q) err = %v, want ErrInvalidPrefix", testCase.in, err)
			}

			got, err := ParsePrefix(testCase.in, ParseOptions{CompatClampMasklen: true})
			if err != nil {
				t.Fatalf("compat ParsePrefix(%q) error = %v", testCase.in, err)
			}

			if got.String() != testCase.want {
				t.Fatalf("compat ParsePrefix(%q) = %s, want %s", testCase.in, got, testCase.want)
			}
		})
	}

	invalid := []string{
		"",
		"   ",
		"not-an-ip",
		"10.0.0.0/",
		"10.0.0.0/24/24",
		"10.0.0.0/24 extra",
		"10.0.0.0/+24",
		"10.0.0.0/-",
		"10.0.0.0/abc",
		"10.0.0.0/9999999999999999999999",
		"10.0.0",
		"10.0.0.1.2/24",
		"10..0.1/24",
		"256.0.0.1/24",
		"10.0.0.-1/24",
		"fe80::1%eth0",
		"fe80::1%eth0/64",
		"2001:db8:::1/64",
	}

	for _, input := range invalid {
		t.Run("invalid_"+input, func(t *testing.T) {

			t.Parallel()
			if got, err := ParsePrefix(input, ParseOptions{}); err == nil {
				t.Fatalf("ParsePrefix(%q) = %s, want error", input, got)
			} else if !errors.Is(err, ErrInvalidPrefix) {
				t.Fatalf("ParsePrefix(%q) err = %v, want ErrInvalidPrefix", input, err)
			}
		})
	}
}

func TestPrefixMaskAndInverseMask(t *testing.T) {

	t.Parallel()

	if PrefixMask(netip.Prefix{}).IsValid() {
		t.Fatal("PrefixMask(invalid) should be invalid")
	}

	if PrefixInverseMask(netip.Prefix{}).IsValid() {
		t.Fatal("PrefixInverseMask(invalid) should be invalid")
	}

	cases := []struct {
		prefix string
		mask   string
		inv    string
	}{
		{"0.0.0.0/0", "0.0.0.0", "255.255.255.255"},
		{"10.0.0.0/8", "255.0.0.0", "0.255.255.255"},
		{"10.0.0.0/20", "255.255.240.0", "0.0.15.255"},
		{"192.0.2.0/24", "255.255.255.0", "0.0.0.255"},
		{"192.0.2.1/32", "255.255.255.255", "0.0.0.0"},
		{"::/0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"2001:db8::/32", "ffff:ffff::", "::ffff:ffff:ffff:ffff:ffff:ffff"},
		{"2001:db8::/35", "ffff:ffff:e000::", "::1fff:ffff:ffff:ffff:ffff:ffff"},
		{"2001:db8::1/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::"},
	}

	for _, test := range cases {
		p := mustPrefix(t, test.prefix)
		if got := PrefixMask(p).String(); got != test.mask {
			t.Errorf("PrefixMask(%s) = %s, want %s", test.prefix, got, test.mask)
		}

		if got := PrefixInverseMask(p).String(); got != test.inv {
			t.Errorf("PrefixInverseMask(%s) = %s, want %s", test.prefix, got, test.inv)
		}
	}
}

func TestExpandRangeAndInsertRange(t *testing.T) {

	t.Parallel()

	// Single-length ^n (fixes C bgpq3 uninitialized max bug).
	got, err := ExpandRange("10.0.0.0/22^24", ParseOptions{}, 0, 100)
	if err != nil {
		t.Fatalf("ExpandRange(^24) error: %v", err)
	}

	want := []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"}
	if len(got) != len(want) {
		t.Fatalf("ExpandRange(^24) len=%d, want %d: %v", len(got), len(want), got)
	}

	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("ExpandRange(^24)[%d] = %s, want %s", i, got[i], want[i])
		}
	}

	// ^+ with maxLen clamping.
	gotPlus, err := ExpandRange("10.0.0.0/23^+", ParseOptions{}, 24, 100)
	if err != nil {
		t.Fatalf("ExpandRange(^+) error: %v", err)
	}

	wantPlus := []string{"10.0.0.0/23", "10.0.0.0/24", "10.0.1.0/24"}
	if len(gotPlus) != len(wantPlus) {
		t.Fatalf("ExpandRange(^+) = %v, want %v", gotPlus, wantPlus)
	}

	for i := range wantPlus {
		if gotPlus[i].String() != wantPlus[i] {
			t.Fatalf("ExpandRange(^+)[%d] = %s, want %s", i, gotPlus[i], wantPlus[i])
		}
	}

	// ^- excludes base prefix.
	gotMinus, err := ExpandRange("10.0.0.0/23^-", ParseOptions{}, 24, 100)
	if err != nil {
		t.Fatalf("ExpandRange(^-) error: %v", err)
	}

	if len(gotMinus) != 2 || gotMinus[0].String() != "10.0.0.0/24" || gotMinus[1].String() != "10.0.1.0/24" {
		t.Fatalf("ExpandRange(^-) = %v, want [/24, /24]", gotMinus)
	}

	// ^n-m with IPv6 and default limit (maxExpanded <= 0).
	gotV6, err := ExpandRange("2001:db8::/32^33-34", ParseOptions{}, 0, 0)
	if err != nil {
		t.Fatalf("ExpandRange(IPv6) error: %v", err)
	}

	if len(gotV6) != 6 { // 2 /33s + 4 /34s
		t.Fatalf("ExpandRange(IPv6) len=%d, want 6", len(gotV6))
	}

	// Empty-result cases: /32^-, /128^-, base > maxLen, min > clamped maxLen.
	for _, expr := range []struct {
		s      string
		maxLen uint8
	}{
		{"10.0.0.1/32^-", 32},
		{"2001:db8::1/128^-", 128},
		{"10.0.0.0/25^25-26", 24},
		{"10.0.0.0/24^26-28", 25},
	} {
		res, rangeErr := ExpandRange(expr.s, ParseOptions{}, expr.maxLen, 100)
		if rangeErr != nil {
			t.Fatalf("ExpandRange(%q, maxLen=%d) err=%v, want nil", expr.s, expr.maxLen, rangeErr)
		}

		if len(res) != 0 {
			t.Fatalf("ExpandRange(%q, maxLen=%d) = %v, want empty", expr.s, expr.maxLen, res)
		}
	}

	// Cardinality DoS caps (including >62-bit IPv6 shift overflow).
	for _, expr := range []string{
		"0.0.0.0/0^0-32",
		"10.0.0.0/8^24",
		"::/0^+",
		"::/0^0-128",
		"::/0^63",
	} {
		_, capErr := ExpandRange(expr, ParseOptions{}, 0, 4096)
		if !errors.Is(capErr, ErrRangeTooLarge) {
			t.Fatalf("ExpandRange(%q) err=%v, want ErrRangeTooLarge", expr, capErr)
		}
	}

	// Invalid range syntax & bounds.
	for _, expr := range []string{
		"10.0.0.0/24",
		"10.0.0.0/24^",
		"10.0.0.0/24^   ",
		"^24",
		"notanip^24",
		"10.0.0.0/24^20-25",
		"10.0.0.0/24^28-26",
		"10.0.0.0/24^24-33",
		"2001:db8::/32^32-129",
		"10.0.0.0/24^24-",
		"10.0.0.0/24^-26",
		"10.0.0.0/24^24-abc",
		"10.0.0.0/24^999",
		"10.0.0.0/24^abc",
	} {
		_, invErr := ExpandRange(expr, ParseOptions{}, 0, 100)
		if !errors.Is(invErr, ErrInvalidRange) {
			t.Fatalf("ExpandRange(%q) err=%v, want ErrInvalidRange", expr, invErr)
		}
	}

	// InsertRange directly into trees + family mismatch check.
	ipv4 := IPv4Tree()
	n, err := InsertRange(ipv4, "198.51.100.0/24^25-26", ParseOptions{}, 0, 100)
	if err != nil || n != 6 || ipv4.Len() != 6 {
		t.Fatalf("InsertRange v4 = (%d, %v), len=%d, want (6, nil), 6", n, err, ipv4.Len())
	}

	if _, err := InsertRange(ipv4, "2001:db8::/32^33", ParseOptions{}, 0, 100); !errors.Is(err, ErrFamilyMismatch) {
		t.Fatalf("InsertRange family mismatch err=%v, want ErrFamilyMismatch", err)
	}

	if nZero, err := InsertRange(ipv4, "198.51.100.1/32^-", ParseOptions{}, 32, 100); err != nil || nZero != 0 {
		t.Fatalf("InsertRange empty = (%d, %v), want (0, nil)", nZero, err)
	}

	if _, err := InsertRange(ipv4, "bad^range", ParseOptions{}, 32, 100); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("InsertRange invalid err=%v, want ErrInvalidRange", err)
	}
}

func TestTreeInsertLookupDeleteAndClone(t *testing.T) {

	t.Parallel()

	// Nil-receiver safety.
	var nilTree *Tree
	if !nilTree.Empty() || nilTree.Len() != 0 || nilTree.IsIPv6() || nilTree.Clone() != nil {
		t.Fatal("nil tree invariants failed")
	}

	if nilTree.Insert(mustPrefix(t, "10.0.0.0/8")) {
		t.Fatal("nil.Insert should return false")
	}

	if _, ok := nilTree.Lookup(mustPrefix(t, "10.0.0.0/8")); ok {
		t.Fatal("nil.Lookup should return false")
	}

	if nilTree.Delete(mustPrefix(t, "10.0.0.0/8")) {
		t.Fatal("nil.Delete should return false")
	}

	for range nilTree.Entries() {
		t.Fatal("nil.Entries should yield nothing")
	}

	tree := NewTree(false)
	if tree.IsIPv6() || !tree.Empty() || tree.Len() != 0 {
		t.Fatal("fresh IPv4 tree invariants failed")
	}

	if tree.Clone().Len() != 0 {
		t.Fatal("clone of empty tree should be empty")
	}

	// Wrong family & invalid prefix rejected.
	if tree.Insert(netip.Prefix{}) {
		t.Fatal("Insert(invalid) should fail")
	}

	if tree.Insert(mustPrefix(t, "2001:db8::/32")) {
		t.Fatal("Insert(IPv6 into IPv4 tree) should fail")
	}

	// Insert set covering all 4 Patricia branches (glue split, supernet insert,
	// left/right descent, glue promotion, duplicate).
	prefixes := []string{
		"81.9.100.10/32",
		"217.170.80.83/32",
		"217.170.80.84/32",
		"217.170.80.85/32",
		"217.170.80.86/32",
		"217.170.80.87/32",
		"217.170.80.90/32",
		"127.0.0.1/32",
		"127.0.0.0/24", // supernet of 127.0.0.1/32
		"128.0.0.0/1",
		"0.0.0.0/0", // promote glue root to active!
	}

	for _, s := range prefixes {
		if !tree.Insert(mustPrefix(t, s)) {
			t.Fatalf("Insert(%s) = false, want true", s)
		}
	}

	// Duplicate insert returns false.
	if tree.Insert(mustPrefix(t, "217.170.80.90/32")) {
		t.Fatal("duplicate Insert should return false")
	}

	if tree.Len() != len(prefixes) || tree.Empty() {
		t.Fatalf("Len() = %d, want %d", tree.Len(), len(prefixes))
	}

	// Longest-prefix match lookups.
	if got, ok := tree.Lookup(mustPrefix(t, "127.0.0.1/26")); !ok || got.Prefix.String() != "127.0.0.0/24" {
		t.Fatalf("Lookup(127.0.0.1/26) = (%v, %v), want 127.0.0.0/24", got, ok)
	}

	if got, ok := tree.Lookup(mustPrefix(t, "127.0.0.1/32")); !ok || got.Prefix.String() != "127.0.0.1/32" {
		t.Fatalf("Lookup(127.0.0.1/32) = (%v, %v), want 127.0.0.1/32", got, ok)
	}

	if got, ok := tree.Lookup(mustPrefix(t, "1.1.1.1/32")); !ok || got.Prefix.String() != "0.0.0.0/0" {
		t.Fatalf("Lookup(1.1.1.1/32) = (%v, %v), want 0.0.0.0/0", got, ok)
	}

	if _, ok := tree.LookupExact(mustPrefix(t, "127.0.0.0/25")); ok {
		t.Fatal("LookupExact(127.0.0.0/25) should be false")
	}

	if got, ok := tree.LookupExact(mustPrefix(t, "127.0.0.0/24")); !ok || got.Prefix.String() != "127.0.0.0/24" {
		t.Fatalf("LookupExact(127.0.0.0/24) = (%v, %v)", got, ok)
	}

	if _, ok := tree.LookupExact(mustPrefix(t, "127.0.0.2/32")); ok {
		t.Fatal("LookupExact(127.0.0.2/32) descending off leaf should be false")
	}

	if got, ok := tree.Lookup(mustPrefix(t, "127.0.0.2/32")); !ok || got.Prefix.String() != "127.0.0.0/24" {
		t.Fatalf("Lookup(127.0.0.2/32) = (%v, %v), want 127.0.0.0/24", got, ok)
	}

	// Lookup shorter than a single-node root.
	single := IPv4Tree()
	single.Insert(mustPrefix(t, "192.0.2.0/24"))
	if _, ok := single.Lookup(mustPrefix(t, "192.0.0.0/16")); ok {
		t.Fatal("Lookup of supernet above root should be false")
	}

	if _, ok := single.LookupExact(mustPrefix(t, "192.0.2.1/32")); ok {
		t.Fatal("LookupExact below leaf should be false")
	}

	// Delete 0.0.0.0/0 (has both children -> becomes glue!).
	if !tree.Delete(mustPrefix(t, "0.0.0.0/0")) {
		t.Fatal("Delete(0.0.0.0/0) = false")
	}

	if _, ok := tree.Lookup(mustPrefix(t, "1.1.1.1/32")); ok {
		t.Fatal("Lookup(1.1.1.1/32) should fail after deleting 0.0.0.0/0")
	}

	if _, ok := tree.Lookup(mustPrefix(t, "0.0.0.0/0")); ok {
		t.Fatal("Lookup(0.0.0.0/0) on glue root should fail")
	}

	if tree.Delete(mustPrefix(t, "0.0.0.0/0")) {
		t.Fatal("second Delete(0.0.0.0/0) should return false")
	}

	// Delete leaf, single-child node, and glue-collapse chain.
	if !tree.Delete(mustPrefix(t, "127.0.0.0/24")) {
		t.Fatal("Delete(127.0.0.0/24) = false")
	}

	if _, ok := tree.LookupExact(mustPrefix(t, "127.0.0.1/32")); !ok {
		t.Fatal("127.0.0.1/32 should remain after deleting parent 127.0.0.0/24")
	}

	if !tree.Delete(mustPrefix(t, "217.170.80.90/32")) {
		t.Fatal("Delete(217.170.80.90/32) = false")
	}

	// Clone independence & exact single-slab allocation.
	cloned := tree.Clone()
	origEntries := collectEntries(tree)
	cpEntries := collectEntries(cloned)
	if !slices.Equal(origEntries, cpEntries) {
		t.Fatalf("Clone entries mismatch: got %v, want %v", cpEntries, origEntries)
	}

	cloned.Insert(mustPrefix(t, "198.51.100.0/24"))
	cloned.Delete(mustPrefix(t, "81.9.100.10/32"))
	if _, ok := tree.LookupExact(mustPrefix(t, "198.51.100.0/24")); ok {
		t.Fatal("orig tree mutated by clone Insert")
	}

	if _, ok := tree.LookupExact(mustPrefix(t, "81.9.100.10/32")); !ok {
		t.Fatal("orig tree mutated by clone Delete")
	}

	// Delete every remaining node from cp and verify it becomes completely empty.
	for _, e := range collectEntries(cloned) {
		if !cloned.Delete(e.Prefix) {
			t.Fatalf("Delete(%s) failed", e.Prefix)
		}
	}

	if !cloned.Empty() || cloned.Len() != 0 || cloned.nodeCount != 0 {
		t.Fatalf("after deleting all entries: empty=%v len=%d nodeCount=%d", cloned.Empty(), cloned.Len(), cloned.nodeCount)
	}

	// Early break in Entries().
	seen := 0
	for range tree.Entries() {
		seen++
		if seen == 2 {
			break
		}
	}

	if seen != 2 {
		t.Fatalf("early break yielded %d entries, want 2", seen)
	}
}

func TestTreeIPv6Operations(t *testing.T) {

	t.Parallel()

	tree := IPv6Tree()
	if !tree.IsIPv6() {
		t.Fatal("IPv6Tree().IsIPv6() = false")
	}

	ipv6 := []string{
		"2001:1b00::/32",
		"2001:1b01::/32",
		"2001:1b00::/33",
		"2001:1b00::1/128",
		"2001:1b00::8000:0/113",
		"2001:1b00::/128",
	}

	for _, s := range ipv6 {
		if !tree.Insert(mustPrefix(t, s)) {
			t.Fatalf("Insert(%s) failed", s)
		}
	}

	if tree.Len() != len(ipv6) {
		t.Fatalf("IPv6 Len() = %d, want %d", tree.Len(), len(ipv6))
	}

	if got, ok := tree.Lookup(mustPrefix(t, "2001:1b00::2/128")); !ok || got.Prefix.String() != "2001:1b00::/33" {
		t.Fatalf("Lookup(2001:1b00::2/128) = (%v, %v), want 2001:1b00::/33", got, ok)
	}

	if got, ok := tree.Lookup(mustPrefix(t, "2001:1b00::1/128")); !ok || got.Prefix.String() != "2001:1b00::1/128" {
		t.Fatalf("Lookup(2001:1b00::1/128) = (%v, %v), want 2001:1b00::1/128", got, ok)
	}

	// Bit boundary tests around bit 64 and 128.
	if bitIsSet(mustPrefix(t, "2001:db8::/32"), 0) || bitIsSet(mustPrefix(t, "2001:db8::/32"), 129) {
		t.Fatal("out-of-range IPv6 bitIsSet should return false")
	}

	if bitIsSet(mustPrefix(t, "10.0.0.0/8"), 0) || bitIsSet(mustPrefix(t, "10.0.0.0/8"), 33) {
		t.Fatal("out-of-range IPv4 bitIsSet should return false")
	}
}

func TestEntryMatches(t *testing.T) {

	t.Parallel()

	exact := Entry{Prefix: mustPrefix(t, "10.0.0.0/24")}
	if !exact.Matches(mustPrefix(t, "10.0.0.1/24")) {
		t.Fatal("exact.Matches canonical equivalent failed")
	}

	if exact.Matches(mustPrefix(t, "10.0.0.0/25")) {
		t.Fatal("exact.Matches should reject more specific")
	}

	if (Entry{}).Matches(mustPrefix(t, "10.0.0.0/24")) || exact.Matches(netip.Prefix{}) {
		t.Fatal("invalid prefix should not match")
	}

	agg := Entry{
		Prefix:       mustPrefix(t, "10.0.0.0/22"),
		IsAggregate:  true,
		AggregateLow: 23,
		AggregateHi:  24,
	}

	if agg.Matches(mustPrefix(t, "10.0.0.0/22")) {
		t.Fatal("agg [23,24] should reject /22")
	}

	if !agg.Matches(mustPrefix(t, "10.0.2.0/23")) {
		t.Fatal("agg [23,24] should accept 10.0.2.0/23")
	}

	if !agg.Matches(mustPrefix(t, "10.0.3.0/24")) {
		t.Fatal("agg [23,24] should accept 10.0.3.0/24")
	}

	if agg.Matches(mustPrefix(t, "10.0.3.0/25")) {
		t.Fatal("agg [23,24] should reject /25")
	}

	if agg.Matches(mustPrefix(t, "10.0.4.0/24")) {
		t.Fatal("agg should reject outside prefix")
	}

	if agg.Matches(mustPrefix(t, "2001:db8::/24")) {
		t.Fatal("IPv4 agg should reject IPv6")
	}
}

func TestIsBogonAndStripBogons(t *testing.T) {

	t.Parallel()

	if IsBogon(netip.Prefix{}) {
		t.Fatal("IsBogon(invalid) should be false")
	}

	bogons := []string{
		"0.0.0.0/0",
		"0.1.2.0/24",
		"10.20.30.0/24",
		"100.64.0.0/10",
		"100.127.255.0/24",
		"127.0.0.1/32",
		"169.254.1.0/24",
		"172.16.5.0/24",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.1.0/24",
		"198.18.0.0/16",
		"198.51.100.0/24",
		"203.0.113.128/25",
		"224.0.0.0/24",
		"240.0.0.0/8",
		"255.255.255.255/32",
		"::/0",
		"::1/128",
		"64:ff9b::/96",
		"100::/64",
		"2001:db8:1234::/48",
		"3fff::/20",
		"fc00::/7",
		"fd12:3456::/32",
		"fe80::/64",
		"ff02::/16",
	}

	for _, s := range bogons {
		if !IsBogon(mustPrefix(t, s)) {
			t.Errorf("IsBogon(%s) = false, want true", s)
		}
	}

	public := []string{
		"1.1.1.0/24",
		"8.8.8.0/24",
		"81.9.0.0/20",
		"100.63.0.0/16",
		"172.32.0.0/16",
		"192.0.1.0/24",
		"198.20.0.0/16",
		"2001:4860::/32",
		"2606:4700::/32",
		"2a00:1450::/32",
	}

	for _, s := range public {
		if IsBogon(mustPrefix(t, s)) {
			t.Errorf("IsBogon(%s) = true, want false", s)
		}
	}

	var nilTree *Tree
	if nilTree.StripBogons() != 0 {
		t.Fatal("nil.StripBogons() != 0")
	}

	ipv4 := IPv4Tree()
	ipv4.Insert(mustPrefix(t, "0.0.0.0/0"))
	ipv4.Insert(mustPrefix(t, "10.0.0.0/8"))
	ipv4.Insert(mustPrefix(t, "192.168.1.0/24"))
	ipv4.Insert(mustPrefix(t, "81.9.0.0/20"))
	ipv4.Insert(mustPrefix(t, "1.1.1.0/24"))

	if removed := ipv4.StripBogons(); removed != 3 {
		t.Fatalf("StripBogons() = %d, want 3", removed)
	}

	if ipv4.Len() != 2 {
		t.Fatalf("remaining Len() = %d, want 2", ipv4.Len())
	}

	v6 := IPv6Tree()
	v6.Insert(mustPrefix(t, "::/0"))
	v6.Insert(mustPrefix(t, "2001:db8::/32"))
	v6.Insert(mustPrefix(t, "2606:4700::/32"))
	if removed := v6.StripBogons(); removed != 2 || v6.Len() != 1 {
		t.Fatalf("IPv6 StripBogons = %d, len=%d, want 2, 1", removed, v6.Len())
	}
}
