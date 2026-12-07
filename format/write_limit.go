package format

import (
	"io"
)

type writeLimit struct {
	w         io.Writer
	remaining int64
	exceeded  bool
	done      <-chan struct{}
	ctxErr    func() error
}

func (l *writeLimit) Write(p []byte) (int, error) {

	select {
	case <-l.done:
		return 0, l.ctxErr()
	default:
	}

	if int64(len(p)) > l.remaining {
		l.exceeded = true
		return 0, ErrOutputLimitExceeded
	}

	n, err := l.w.Write(p)
	l.remaining -= int64(n)
	return n, err
}
