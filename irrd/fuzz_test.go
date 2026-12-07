package irrd

import (
	"bufio"
	"io"
	"testing"
)

type chunkReader struct {
	data  []byte
	chunk int
}

func (reader *chunkReader) Read(data []byte) (int, error) {

	if len(reader.data) == 0 {
		return 0, io.EOF
	}

	n := min(len(data), len(reader.data), max(reader.chunk, 1))
	copy(data[:n], reader.data[:n])
	reader.data = reader.data[n:]
	return n, nil
}

func FuzzIRRdProtocolReader(f *testing.F) {

	seeds := [][]byte{
		[]byte("A12\n10.0.0.0/24\nC\n"),
		[]byte("A18\n  AS20597  AS112 \nC\n"),
		[]byte("A0\nC\n"),
		[]byte("C\n"),
		[]byte("D\n"),
		[]byte("E multiple keys\n"),
		[]byte("F source unavailable\n"),
		[]byte("A999999999999\n"),
		[]byte("A-1\n"),
		[]byte("A5\nabc"),
		[]byte("Z\n"),
		[]byte(""),
	}

	for _, s := range seeds {
		f.Add(s, uint8(1))
		f.Add(s, uint8(7))
		f.Add(s, uint8(64))
	}

	const maxPayloadBytes = 64 << 10

	f.Fuzz(func(t *testing.T, raw []byte, chunkSize uint8) {

		cr := &chunkReader{data: raw, chunk: int(chunkSize)}
		br := bufio.NewReaderSize(cr, 16)

		resp, err := readResponse(br, maxPayloadBytes)
		if err != nil {
			return
		}

		if resp.PayloadBytes > maxPayloadBytes {
			t.Fatalf("readResponse accepted payload %d > max %d", resp.PayloadBytes, maxPayloadBytes)
		}
	})
}
