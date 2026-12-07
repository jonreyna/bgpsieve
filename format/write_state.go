package format

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
)

const (
	protoIPv4     = "ip"
	protoIPv6     = "ipv6"
	emptyPrefixV4 = "0.0.0.0/0"
	emptyPrefixV6 = "::/0"
	decimalBase   = 10
)

type writeState struct {
	bw     *bufio.Writer
	ownBuf bool
	err    error
	numBuf [24]byte
}

func newWriteState(writer io.Writer) *writeState {

	if bw, ok := writer.(*bufio.Writer); ok {
		return &writeState{bw: bw}
	}

	return &writeState{
		bw:     bufio.NewWriter(writer),
		ownBuf: true,
	}
}

func (state *writeState) writeString(raw string) {

	if state.err != nil {
		return
	}

	_, state.err = state.bw.WriteString(raw)
}

func (state *writeState) writeByte(data byte) {

	if state.err != nil {
		return
	}

	state.err = state.bw.WriteByte(data)
}

func (state *writeState) writeUint(value uint64) {

	if state.err != nil {
		return
	}

	b := strconv.AppendUint(state.numBuf[:0], value, decimalBase)
	_, state.err = state.bw.Write(b)
}

func (state *writeState) printf(format string, args ...any) {

	if state.err != nil {
		return
	}

	_, state.err = fmt.Fprintf(state.bw, format, args...)
}

func (state *writeState) flush() error {

	if state.err != nil {
		return state.err
	}

	if state.ownBuf {
		state.err = state.bw.Flush()
	}

	return state.err
}
