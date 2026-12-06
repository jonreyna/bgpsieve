package irrd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

const (
	pipelineReadBufSize  = 64 << 10
	pipelineWriteBufSize = 32 << 10
	pipelineFlushBytes   = 16 << 10
)

// Pipeline executes ordered batches of IRRd commands over a single persistent
// connection using a full-duplex bounded-window writer/reader pair.
//
// Setting window to 1 provides sequential (-T) execution through the same code
// path without duplicating protocol framing logic.
type Pipeline struct {
	mu              sync.Mutex
	conn            net.Conn
	br              *bufio.Reader
	bw              *bufio.Writer
	window          int
	maxPayloadBytes int
	ioTimeout       time.Duration
	broken          bool
}

// NewPipeline wraps an already-handshaked IRRd connection in a full-duplex
// [Pipeline].
func NewPipeline(conn net.Conn, br *bufio.Reader, bw *bufio.Writer, window, maxPayloadBytes int, ioTimeout time.Duration) *Pipeline {

	if br == nil {
		br = bufio.NewReaderSize(conn, pipelineReadBufSize)
	}

	if bw == nil {
		bw = bufio.NewWriterSize(conn, pipelineWriteBufSize)
	}

	if window <= 0 {
		window = DefaultPipelineWindow
	}

	if maxPayloadBytes <= 0 {
		maxPayloadBytes = DefaultMaxPayloadBytes
	}

	return &Pipeline{
		conn:            conn,
		br:              br,
		bw:              bw,
		window:          window,
		maxPayloadBytes: maxPayloadBytes,
		ioTimeout:       ioTimeout,
	}
}

// Broken reports whether a transport or framing error has desynchronized the
// underlying connection so it must not be reused.
func (p *Pipeline) Broken() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.broken
}

func (p *Pipeline) markBroken() {
	p.mu.Lock()
	p.broken = true
	p.mu.Unlock()
}

// Execute runs commands using the pipeline's configured window depth.
func (p *Pipeline) Execute(ctx context.Context, commands []string) ([]Response, error) {
	return p.ExecuteWithWindow(ctx, commands, p.window)
}

// ExecuteWithWindow runs commands with an explicit bounded in-flight window
// (for example, 1 for sequential mode).
func (p *Pipeline) ExecuteWithWindow(ctx context.Context, commands []string, window int) ([]Response, error) {

	if len(commands) == 0 {
		return nil, nil
	}

	for _, cmd := range commands {
		if err := validateCommand(cmd); err != nil {
			return nil, err
		}
	}

	if window <= 0 {
		window = p.window
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.broken {
		return nil, fmt.Errorf("%w: connection broken", ErrMalformedReply)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := p.applyDeadline(ctx); err != nil {
		p.broken = true
		return nil, err
	}

	stopCancel := context.AfterFunc(ctx, func() {
		if dlErr := p.conn.SetDeadline(time.Now()); dlErr != nil {
			// Best-effort unblock of in-flight I/O; connection will be marked broken.
			return
		}
	})

	defer func() {
		if !stopCancel() {
			p.broken = true
		}

		if !p.broken {
			if dlErr := p.conn.SetDeadline(time.Time{}); dlErr != nil {
				p.broken = true
			}
		}
	}()

	return p.runFullDuplex(ctx, commands, window)
}

func (p *Pipeline) applyDeadline(ctx context.Context) error {

	if dl, ok := ctx.Deadline(); ok {
		return p.conn.SetDeadline(dl)
	}

	if p.ioTimeout > 0 {
		return p.conn.SetDeadline(time.Now().Add(p.ioTimeout))
	}

	return p.conn.SetDeadline(time.Time{})
}

func (p *Pipeline) runFullDuplex(ctx context.Context, commands []string, window int) ([]Response, error) {

	inFlight := make(chan int, window)
	slots := make(chan struct{}, window)
	readStop := make(chan struct{})
	writerDone := make(chan error, 1)

	go p.writeLoop(commands, window, inFlight, slots, readStop, writerDone)

	responses := make([]Response, len(commands))
	var readErr error

	for idx := range inFlight {
		resp, err := readResponse(p.br, p.maxPayloadBytes)
		<-slots
		if err != nil {
			readErr = err
			p.broken = true
			close(readStop)
			if dlErr := p.conn.SetDeadline(time.Now()); dlErr != nil {
				break
			}

			break
		}

		responses[idx] = resp
	}

	writeErr := <-writerDone
	if writeErr != nil {
		p.broken = true
	}

	if readErr != nil {
		return nil, mapContextErr(ctx, readErr)
	}

	if writeErr != nil {
		return nil, mapContextErr(ctx, writeErr)
	}

	return responses, nil
}

func mapContextErr(ctx context.Context, err error) error {

	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}

	if dl, ok := ctx.Deadline(); ok && errors.Is(err, os.ErrDeadlineExceeded) && !time.Now().Before(dl.Add(-2*time.Millisecond)) {
		return context.DeadlineExceeded
	}

	return err
}

func (p *Pipeline) writeLoop(commands []string, window int, inFlight chan<- int, slots chan<- struct{}, readStop <-chan struct{}, done chan<- error) {

	defer close(inFlight)

	abortRead := func(err error) {
		if dlErr := p.conn.SetDeadline(time.Now()); dlErr != nil {
			done <- err
			return
		}

		done <- err
	}

	for i, cmd := range commands {
		select {
		case slots <- struct{}{}:

		case <-readStop:
			done <- nil
			return
		}

		if _, err := p.bw.WriteString(cmd); err != nil {
			abortRead(err)
			return
		}

		if err := p.bw.WriteByte('\n'); err != nil {
			abortRead(err)
			return
		}

		// Flush when window is 1 (true sequential mode), when the window is full,
		// on the final command, or once enough bytes have accumulated.
		if window == 1 || len(slots) >= window || i == len(commands)-1 || p.bw.Buffered() >= pipelineFlushBytes {
			if err := p.bw.Flush(); err != nil {
				abortRead(err)
				return
			}
		}

		select {
		case inFlight <- i:

		case <-readStop:
			done <- nil
			return
		}
	}

	done <- nil
}
