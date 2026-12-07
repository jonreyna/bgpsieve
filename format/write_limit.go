package format

import (
	"fmt"
	"io"
)

type writeLimit struct {
	w         io.Writer
	remaining int64
	exceeded  bool
	done      <-chan struct{}
	ctxErr    func() error
}

// Write forwards data to the underlying writer until the byte budget or context ends.
func (limit *writeLimit) Write(data []byte) (int, error) {

	select {
	case <-limit.done:
		return 0, limit.ctxErr()
	default:
	}

	if int64(len(data)) > limit.remaining {
		limit.exceeded = true
		return 0, ErrOutputLimitExceeded
	}

	written, err := limit.w.Write(data)
	limit.remaining -= int64(written)
	if err != nil {
		return written, fmt.Errorf("write template output: %w", err)
	}

	return written, nil
}
