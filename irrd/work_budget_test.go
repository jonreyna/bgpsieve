package irrd

import (
	"bufio"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBudgetBoundaries(t *testing.T) {

	t.Parallel()
	for _, limit := range []int{maxCommands, maxBytes, maxTokens, maxRoutes} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {

			t.Parallel()
			var counter atomic.Int64
			for _, n := range []int{limit - 1, 1} {
				if err := charge(&counter, n, limit, "units"); err != nil {
					t.Fatal(err)
				}
			}

			if err := charge(&counter, 1, limit, "units"); !errors.Is(err, ErrPayloadTooLarge) {
				t.Fatal(err)
			}
		})
	}
}

func TestPayloadTokenCeiling(t *testing.T) {

	t.Parallel()
	for _, count := range []int{maxReplyTokens - 1, maxReplyTokens, maxReplyTokens + 1} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {

			t.Parallel()
			body := strings.Repeat("x ", count)
			reader := bufio.NewReader(strings.NewReader(fmt.Sprintf("A%d\n%sC\n", len(body), body)))
			response, err := readResponse(reader, DefaultMaxPayloadBytes)
			if count > maxReplyTokens {
				if !errors.Is(err, ErrPayloadTooLarge) || len(response.Tokens) != 0 {
					t.Fatalf("accepted %d tokens", len(response.Tokens))
				}

				return
			}

			if err != nil || len(response.Tokens) != count {
				t.Fatalf("got %d tokens, %v", len(response.Tokens), err)
			}
		})
	}
}
