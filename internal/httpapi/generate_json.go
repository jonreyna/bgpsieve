package httpapi

import (
	"bufio"
	"encoding/json"
	"errors"

	"github.com/jonreyna/bgpsieve"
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
		return nil, errors.New("generate JSON envelope already holds entries")
	}

	head, err := json.Marshal(env)
	if err != nil {
		return nil, err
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
		return err
	}

	if encoder.result != nil {
		if err := writeEntries(buffered, encoder.result); err != nil {
			return err
		}
	}

	return buffered.WriteByte('}')
}

func writeEntries(buffered *bufio.Writer, res *bgpsieve.Result) error {

	if _, err := buffered.WriteString(`,"entries":[`); err != nil {
		return err
	}

	first := true
	writeEntry := func(dto GenerateEntryDTO) error {

		if !first {
			if err := buffered.WriteByte(','); err != nil {
				return err
			}
		}

		first = false
		b, err := json.Marshal(dto)
		if err != nil {
			return err
		}

		_, err = buffered.Write(b)
		return err
	}

	if res.V4 != nil {
		for e := range res.V4.Entries() {
			if err := writeEntry(toEntryDTO(e.Prefix.String(), e.IsAggregate, e.AggregateLow, e.AggregateHi)); err != nil {
				return err
			}
		}
	}

	if res.V6 != nil {
		for e := range res.V6.Entries() {
			if err := writeEntry(toEntryDTO(e.Prefix.String(), e.IsAggregate, e.AggregateLow, e.AggregateHi)); err != nil {
				return err
			}
		}
	}

	return buffered.WriteByte(']')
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
