package rpki

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type rawVRPDocument struct {
	metadata  *rawVRPMetadata
	records   []VRP
	malformed int
}

// Decode each entry before reading the next. Routinator source annotations
// can be much larger than the effective records we retain.
func readDocument(decoder *json.Decoder, limit int) (*rawVRPDocument, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("start document: %w", err)
	}
	if token != json.Delim('{') {
		return nil, ErrInvalidVRP
	}
	var doc rawVRPDocument
	var metadataSeen bool
	for decoder.More() {
		field, fieldErr := decoder.Token()
		if fieldErr != nil {
			return nil, fmt.Errorf("read field: %w", fieldErr)
		}
		key, ok := field.(string)
		if !ok {
			return nil, ErrInvalidVRP
		}
		switch strings.ToLower(key) {
		case "roas":
			if doc.records != nil {
				return nil, ErrInvalidVRP
			}
			err = doc.readRecords(decoder, limit)
		case "metadata":
			if metadataSeen {
				return nil, ErrInvalidVRP
			}
			metadataSeen = true
			err = decoder.Decode(&doc.metadata)
		default:
			var unused json.RawMessage
			err = decoder.Decode(&unused)
		}
		if err != nil {
			return nil, fmt.Errorf("decode field: %w", err)
		}
	}
	if _, err = decoder.Token(); err != nil {
		return nil, fmt.Errorf("end document: %w", err)
	}
	if _, err = decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidVRP
	}
	return &doc, nil
}

func (doc *rawVRPDocument) readRecords(decoder *json.Decoder, limit int) error {
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("start records: %w", err)
	}
	if token != json.Delim('[') {
		return ErrInvalidVRP
	}
	doc.records = make([]VRP, 0)
	for decoder.More() {
		if len(doc.records)+doc.malformed >= limit {
			return fmt.Errorf("%w: limit %d", ErrTooManyVRPs, limit)
		}
		var entry rawROAEntry
		if decodeErr := decoder.Decode(&entry); decodeErr != nil {
			return fmt.Errorf("read authorization: %w", decodeErr)
		}
		value, ok := decodeROAEntry(entry)
		if !ok {
			doc.malformed++
			continue
		}
		doc.records = append(doc.records, value)
	}
	if _, err = decoder.Token(); err != nil {
		return fmt.Errorf("end records: %w", err)
	}
	return nil
}
