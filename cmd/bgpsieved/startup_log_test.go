package main

import (
	"bytes"
	"context"
)

// Cancel only once both actual listeners have bound and started serving.
type startupLog struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (log *startupLog) Write(data []byte) (int, error) {
	if bytes.Contains(data, []byte("metrics server started")) {
		log.cancel()
	}
	return log.Buffer.Write(data)
}
