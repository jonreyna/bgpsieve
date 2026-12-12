package rpki_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve/rpki"
)

func TestValidatorStreamingBounds(t *testing.T) {
	t.Parallel()
	const one = `{"asn":1,"prefix":"::/0"}`
	for _, doc := range []string{
		`{"roas":[` + one + `],"roas":[` + one + `]}`,
		`{"roas":[` + one + `],"metadata":{},"metadata":{}}`,
		`{"roas":[` + one + `]}{}`, `{"roas":{}}`, `[]`, `{"roas":[1]}`, `{"roas":[` + one + `]`, `{"roas":[`, `{"roas":`, `{"metadata":false}`, `{"other":{]`, `{"roas":null}`, `{"roas":[` + one + `],}`,
	} {
		if table, err := rpki.LoadJSON(strings.NewReader(doc), &rpki.LoadOptions{MaxAge: -1}); table != nil || !errors.Is(err, rpki.ErrInvalidVRP) {
			t.Errorf("accepted %s: %v", doc, err)
		}
	}
	doc := `{"other":[1],"roas":[` + one + `],"metadata":{}}`
	opts := &rpki.LoadOptions{MaxAge: -1, MaxBytes: int64(len(doc))}
	if table, err := rpki.LoadJSON(strings.NewReader(doc), opts); err != nil || table.Len() != 1 {
		t.Fatal(err)
	}
	if table, err := rpki.LoadJSON(strings.NewReader(doc+" "), opts); table != nil || !errors.Is(err, rpki.ErrPayloadTooLarge) {
		t.Fatal(err)
	}
}
