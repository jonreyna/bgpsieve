package obs

import (
	"fmt"
	"io"
)

type writeCount struct {
	w io.Writer
	n int64
}

// Write forwards data to the underlying writer and adds the written byte count.
func (counter *writeCount) Write(data []byte) (int, error) {

	written, err := counter.w.Write(data)
	counter.n += int64(written)
	if err != nil {
		return written, fmt.Errorf("write counted output: %w", err)
	}

	return written, nil
}
