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
func NewPipeline(
	conn net.Conn,
	reader *bufio.Reader,
	buffered *bufio.Writer,
	window, maxPayloadBytes int,
	ioTimeout time.Duration,
) *Pipeline {

	if reader == nil {
		reader = bufio.NewReaderSize(conn, pipelineReadBufSize)
	}

	if buffered == nil {
		buffered = bufio.NewWriterSize(conn, pipelineWriteBufSize)
	}

	if window <= 0 {
		window = DefaultPipelineWindow
	}

	if maxPayloadBytes <= 0 {
		maxPayloadBytes = DefaultMaxPayloadBytes
	}

	return &Pipeline{
		conn:            conn,
		br:              reader,
		bw:              buffered,
		window:          window,
		maxPayloadBytes: maxPayloadBytes,
		ioTimeout:       ioTimeout,
	}
}

// Broken reports whether a transport or framing error has desynchronized the
// underlying connection so it must not be reused.
func (pipeline *Pipeline) Broken() bool {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	return pipeline.broken
}

// Execute runs commands using the pipeline's configured window depth.
func (pipeline *Pipeline) Execute(ctx context.Context, commands []string) ([]Response, error) {
	return pipeline.ExecuteWithWindow(ctx, commands, pipeline.window)
}

// ExecuteWithWindow runs commands with an explicit bounded in-flight window
// (for example, 1 for sequential mode).
func (pipeline *Pipeline) ExecuteWithWindow(ctx context.Context, commands []string, window int) ([]Response, error) {

	if len(commands) == 0 {
		return nil, nil
	}

	ctx = WithWorkBudget(ctx)
	if err := charge(&budgetFor(ctx).commands, len(commands), maxCommands, "commands"); err != nil {
		return nil, err
	}

	for _, cmd := range commands {
		if err := validateCommand(cmd); err != nil {
			return nil, err
		}
	}

	if window <= 0 {
		window = pipeline.window
	}

	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()

	if pipeline.broken {
		return nil, fmt.Errorf("%w: connection broken", ErrMalformedReply)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := pipeline.applyDeadline(ctx); err != nil {
		pipeline.broken = true
		return nil, err
	}

	stopCancel := context.AfterFunc(ctx, func() {

		if dlErr := pipeline.conn.SetDeadline(time.Now()); dlErr != nil {
			// Best-effort unblock of in-flight I/O; connection will be marked broken.
			return
		}
	})

	defer func() {

		if !stopCancel() {
			pipeline.broken = true
		}

		if !pipeline.broken {
			if dlErr := pipeline.conn.SetDeadline(time.Time{}); dlErr != nil {
				pipeline.broken = true
			}
		}
	}()

	return pipeline.runFullDuplex(ctx, commands, window)
}

func (pipeline *Pipeline) markBroken() {
	pipeline.mu.Lock()
	pipeline.broken = true
	pipeline.mu.Unlock()
}

func (pipeline *Pipeline) applyDeadline(ctx context.Context) error {

	var deadline time.Time
	if dl, ok := ctx.Deadline(); ok {
		deadline = dl
	} else if pipeline.ioTimeout > 0 {
		deadline = time.Now().Add(pipeline.ioTimeout)
	}

	if err := pipeline.conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set pipeline deadline: %w", err)
	}

	return nil
}

func (pipeline *Pipeline) runFullDuplex(ctx context.Context, commands []string, window int) ([]Response, error) {

	window = min(window, len(commands))
	inFlight := make(chan int, window)
	slots := make(chan struct{}, window)
	readStop := make(chan struct{})
	writerDone := make(chan error, 1)

	go pipeline.writeLoop(commands, window, inFlight, slots, readStop, writerDone)

	responses := make([]Response, len(commands))
	var readErr error

	for idx := range inFlight {
		resp, err := readBounded(ctx, pipeline.br, pipeline.maxPayloadBytes, budgetFor(ctx))
		<-slots
		if err != nil {
			readErr = err
			pipeline.broken = true
			close(readStop)
			if dlErr := pipeline.conn.SetDeadline(time.Now()); dlErr != nil {
				break
			}

			break
		}

		responses[idx] = resp
	}

	writeErr := <-writerDone
	if writeErr != nil {
		pipeline.broken = true
	}

	if readErr != nil {
		return nil, mapContextErr(ctx, readErr)
	}

	if writeErr != nil {
		return nil, mapContextErr(ctx, writeErr)
	}

	return responses, nil
}

func (pipeline *Pipeline) writeLoop(
	commands []string,
	window int,
	inFlight chan<- int,
	slots chan<- struct{},
	readStop <-chan struct{},
	done chan<- error,
) {

	defer close(inFlight)

	abortRead := func(err error) {

		if dlErr := pipeline.conn.SetDeadline(time.Now()); dlErr != nil {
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

		if _, err := pipeline.bw.WriteString(cmd); err != nil {
			abortRead(err)
			return
		}

		if err := pipeline.bw.WriteByte('\n'); err != nil {
			abortRead(err)
			return
		}

		// Flush when window is 1 (true sequential mode), when the window is full,
		// on the final command, or once enough bytes have accumulated.
		if window == 1 || len(slots) >= window || i == len(commands)-1 || pipeline.bw.Buffered() >= pipelineFlushBytes {
			if err := pipeline.bw.Flush(); err != nil {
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

func mapContextErr(ctx context.Context, err error) error {

	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}

	if dl, ok := ctx.Deadline(); ok && errors.Is(err, os.ErrDeadlineExceeded) &&
		!time.Now().Before(dl.Add(-2*time.Millisecond)) {
		return context.DeadlineExceeded
	}

	return err
}
