package format

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
)

type writeState struct {
	bw     *bufio.Writer
	ownBuf bool
	err    error
	numBuf [24]byte
}

func newWriteState(w io.Writer) *writeState {

	if bw, ok := w.(*bufio.Writer); ok {
		return &writeState{bw: bw}
	}

	return &writeState{
		bw:     bufio.NewWriter(w),
		ownBuf: true,
	}
}

func (ew *writeState) writeString(s string) {
	if ew.err != nil {
		return
	}

	_, ew.err = ew.bw.WriteString(s)
}

func (ew *writeState) writeByte(b byte) {
	if ew.err != nil {
		return
	}

	ew.err = ew.bw.WriteByte(b)
}

func (ew *writeState) writeUint(v uint64) {

	if ew.err != nil {
		return
	}

	b := strconv.AppendUint(ew.numBuf[:0], v, 10)
	_, ew.err = ew.bw.Write(b)
}

func (ew *writeState) printf(format string, args ...any) {
	if ew.err != nil {
		return
	}

	_, ew.err = fmt.Fprintf(ew.bw, format, args...)
}

func (ew *writeState) flush() error {

	if ew.err != nil {
		return ew.err
	}

	if ew.ownBuf {
		ew.err = ew.bw.Flush()
	}

	return ew.err
}
