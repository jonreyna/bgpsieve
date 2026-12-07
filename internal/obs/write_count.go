package obs

import "io"

type writeCount struct {
	w io.Writer
	n int64
}

// Write forwards data to the underlying writer and adds the written byte count.
func (counter *writeCount) Write(data []byte) (int, error) {
	written, err := counter.w.Write(data)
	counter.n += int64(written)
	return written, err
}
