package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/internal/httpapi"
	"github.com/jonreyna/bgpsieve/irrd"
)

func TestProblemTypeURIHasDocumentedHeading(t *testing.T) {

	t.Parallel()

	doc, err := os.ReadFile("../../docs/problems.md")
	if err != nil {
		t.Fatalf("read docs/problems.md: %v", err)
	}

	tests := []struct {
		name        string
		problemType string
	}{
		{name: "validation error", problemType: "validation_error"},
		{name: "limit exceeded", problemType: "limit_exceeded"},
		{name: "rate limited", problemType: "rate_limited"},
		{name: "unauthorized", problemType: "unauthorized"},
		{name: "not found", problemType: "not_found"},
		{name: "not implemented", problemType: "not_implemented"},
		{name: "upstream timeout", problemType: "upstream_timeout"},
		{name: "upstream unavailable", problemType: "upstream_unavailable"},
		{name: "rpki stale", problemType: "rpki_stale"},
		{name: "upstream error", problemType: "upstream_error"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			want := "https://github.com/jonreyna/bgpsieve/blob/main/docs/problems.md#" + test.problemType
			if got := httpapi.ProblemTypeURI(test.problemType); got != want {
				t.Errorf("httpapi.ProblemTypeURI(%q) = %q, want %q", test.problemType, got, want)
			}

			if !strings.Contains(string(doc), "\n## "+test.problemType+"\n") {
				t.Errorf("docs/problems.md has no %q heading for the URI fragment", "## "+test.problemType)
			}
		})
	}
}

func TestProblemResponsesUseProblemTypeURI(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		got  func(t *testing.T) string
		want string
	}{
		{
			name: "single response",
			got: func(t *testing.T) string {

				t.Helper()

				rec := httptest.NewRecorder()
				httpapi.WriteProblem(rec, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")

				var body struct {
					Type string `json:"type"`
				}

				if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
					t.Fatalf("decode problem: %v", err)
				}

				return body.Type
			},
			want: httpapi.ProblemTypeURI("rate_limited"),
		},
		{
			name: "batch item timeout",
			got:  func(*testing.T) string { return httpapi.ToBatchProblem(context.DeadlineExceeded).Type },
			want: httpapi.ProblemTypeURI("upstream_timeout"),
		},
		{
			name: "batch item circuit open",
			got:  func(*testing.T) string { return httpapi.ToBatchProblem(irrd.ErrCircuitOpen).Type },
			want: httpapi.ProblemTypeURI("upstream_unavailable"),
		},
		{
			name: "batch item emptied by rpki pruning",
			got:  func(*testing.T) string { return httpapi.ToBatchProblem(bgpsieve.ErrAllInvalid).Type },
			want: httpapi.ProblemTypeURI("not_found"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			if got := test.got(t); got != test.want {
				t.Errorf("type = %q, want %q", got, test.want)
			}
		})
	}
}
