package obs

import "io"

type writeCount struct {
	w io.Writer
	n int64
}

func (cw *writeCount) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n += int64(n)
	return n, err
}
