package expander

import "testing"

func TestIsSubSetTokenRejectsNonASSetTokens(t *testing.T) {

	t.Parallel()

	cases := []struct {
		tok  string
		want bool
	}{
		{tok: "AS-ELTEL", want: true},
		{tok: "as-customers", want: true},
		{tok: "AS20597:AS-CUSTOMERS", want: true},
		{tok: "as123:as-foo-bar", want: true},
		{tok: "RS-ELTEL", want: false},
		{tok: "AS20597:RS-ROUTES", want: false},
		{tok: "2001:db8::/32", want: false},
		{tok: "2001:db8::1", want: false},
		{tok: "AS-", want: false},
		{tok: "AS20597", want: false},
		{tok: "junk-token", want: false},
		{tok: "", want: false},
	}

	for _, tc := range cases {
		if got := isSubSetToken(tc.tok); got != tc.want {
			t.Errorf("isSubSetToken(%q) = %v, want %v", tc.tok, got, tc.want)
		}
	}
}
