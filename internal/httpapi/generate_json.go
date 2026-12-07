package httpapi

import (
	"bufio"
	"encoding/json"
	"fmt"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/radix"
)

// generateJSON is a [GenerateResponse] ready to stream. Every field but the
// prefix entries is marshaled up front; the entries are written one at a time
// from the result, so a large filter never sits in memory as a slice of DTOs
// and a whole encoded body at once.
type generateJSON struct {
	// head is the marshaled envelope without its entries or closing brace.
	head []byte
	// result supplies the entries; nil when the response carries none.
	result *bgpsieve.Result
}

// newGenerateJSON prepares env for streaming. The envelope must hold no
// entries of its own; they come from res when withEntries is set and res has
// any.
func newGenerateJSON(env *GenerateResponse, res *bgpsieve.Result, withEntries bool) (*generateJSON, error) {

	if len(env.Entries) > 0 {
		return nil, fmt.Errorf("%w: generate JSON envelope already holds entries", errUnexpectedEntries)
	}

	head, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("marshal generate JSON envelope: %w", err)
	}

	g := &generateJSON{head: head[:len(head)-1]}
	if withEntries && resultEntryCount(res) > 0 {
		g.result = res
	}

	return g, nil
}

// writeTo writes the envelope to bw as one JSON object and leaves flushing to
// the caller. Its fields come out in the order encoding/json would use, since
// entries follow config and AS-mode responses, the only ones with asns, carry
// no entries.
func (encoder *generateJSON) writeTo(buffered *bufio.Writer) error {

	if _, err := buffered.Write(encoder.head); err != nil {
		return fmt.Errorf("write generate JSON head: %w", err)
	}

	if encoder.result != nil {
		if err := writeEntries(buffered, encoder.result); err != nil {
			return err
		}
	}

	if err := buffered.WriteByte('}'); err != nil {
		return fmt.Errorf("write generate JSON closing brace: %w", err)
	}

	return nil
}

func writeEntries(buffered *bufio.Writer, res *bgpsieve.Result) error {

	if _, err := buffered.WriteString(`,"entries":[`); err != nil {
		return fmt.Errorf("write generate JSON entries prefix: %w", err)
	}

	first := true
	if err := writeTreeEntries(buffered, res.V4, &first); err != nil {
		return err
	}

	if err := writeTreeEntries(buffered, res.V6, &first); err != nil {
		return err
	}

	if err := buffered.WriteByte(']'); err != nil {
		return fmt.Errorf("write generate JSON entries suffix: %w", err)
	}

	return nil
}

func writeTreeEntries(buffered *bufio.Writer, tree *radix.Tree, first *bool) error {

	if tree == nil {
		return nil
	}

	for entry := range tree.Entries() {
		if !*first {
			if err := buffered.WriteByte(','); err != nil {
				return fmt.Errorf("write generate JSON entry separator: %w", err)
			}
		}

		*first = false
		dto := toEntryDTO(entry.Prefix.String(), entry.IsAggregate, entry.AggregateLow, entry.AggregateHi)
		encoded, err := json.Marshal(dto)
		if err != nil {
			return fmt.Errorf("marshal generate JSON entry: %w", err)
		}

		if _, err := buffered.Write(encoded); err != nil {
			return fmt.Errorf("write generate JSON entry: %w", err)
		}
	}

	return nil
}

// resultEntryCount reports how many prefix entries res holds.
func resultEntryCount(res *bgpsieve.Result) int {

	if res == nil {
		return 0
	}

	count := 0
	if res.V4 != nil {
		count += res.V4.Len()
	}

	if res.V6 != nil {
		count += res.V6.Len()
	}

	return count
}
