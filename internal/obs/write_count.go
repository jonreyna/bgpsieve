package obs

import "io"

type writeCount struct {
	w io.Writer
	n int64
}

func (counter *writeCount) Write(p []byte) (int, error) {
	n, err := counter.w.Write(p)
	counter.n += int64(n)
	return n, err
}
