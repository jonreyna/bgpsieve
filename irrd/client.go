package irrd

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const closeWriteTimeout = 2 * time.Second

// Client manages a single persistent IRRd TCP session supporting both lazy
// connection (for CLI invocations where static-only queries require zero I/O)
// and eager [Dial] (for connection pools).
//
// Client satisfies [Querier] and [io.Closer].
type Client struct {
	addr string
	cfg  clientConfig

	gate         chan struct{}
	mu           sync.Mutex
	conn         net.Conn
	bw           *bufio.Writer
	pipeline     *Pipeline
	canonSources string
	closed       bool
	created      time.Time
}

// NewClient constructs a lazy-dialing IRRd [*Client] targeting addr.
// No TCP connection is opened until [Client.QueryBatch] is called with a
// non-empty command batch.
func NewClient(addr string, opts ...ClientOption) *Client {

	cfg := defaultClientConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &Client{
		gate: make(chan struct{}, 1), addr: addr,
		cfg: cfg,
	}
}

// Dial connects immediately to addr and performs the IRRd persistent-mode
// handshake (!!, optional !s<sources>, optional !n<identify>).
func Dial(ctx context.Context, addr string, opts ...ClientOption) (*Client, error) {

	c := NewClient(addr, opts...)
	if _, err := c.ensureConnected(ctx, c.cfg.sources); err != nil {
		return nil, err
	}

	return c, nil
}

// QueryBatch executes req.Commands on the IRRd session in FIFO order.
// When req is nil or req.Commands is empty, QueryBatch returns nil without dialing.
func (client *Client) QueryBatch(ctx context.Context, req *BatchRequest) ([]Response, error) {

	if req == nil || len(req.Commands) == 0 {
		return nil, nil
	}

	// Source selection and temporary exclusions are session-wide state.
	select {
	case client.gate <- struct{}{}:
		defer func() { <-client.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sources := client.cfg.sources
	if len(req.Sources) > 0 {
		sources = req.Sources
	}

	prefix, err := client.ensureConnected(ctx, sources)
	if err != nil {
		return nil, err
	}

	window := client.cfg.pipelineWindow
	if client.cfg.sequential || req.Sequential {
		window = 1
	}

	if len(req.ExcludeSets) > 0 {
		return executeWithExcludeSets(ctx, prefix, req.ExcludeSets, req.Commands, window)
	}

	return prefix.ExecuteWithWindow(ctx, req.Commands, window)
}

func executeWithExcludeSets(
	ctx context.Context,
	pipeline *Pipeline,
	excludeSets, commands []string,
	window int,
) ([]Response, error) {

	canonExcludes, err := CanonicalExcludeSets(excludeSets)
	if err != nil {
		return nil, err
	}

	if canonExcludes == "" {
		return pipeline.ExecuteWithWindow(ctx, commands, window)
	}

	setResp, err := pipeline.ExecuteWithWindow(ctx, []string{"!e" + canonExcludes}, 1)
	if err != nil {
		return nil, err
	}

	if len(setResp) != 1 || setResp[0].Code != 'C' {
		msg := ""
		if len(setResp) == 1 {
			msg = setResp[0].Message
		}

		return nil, fmt.Errorf("%w: %s", ErrExcludeUnsupported, msg)
	}

	resps, execErr := pipeline.ExecuteWithWindow(ctx, commands, window)
	clearResp, clearErr := pipeline.ExecuteWithWindow(ctx, []string{"!e"}, 1)
	if clearErr != nil || len(clearResp) != 1 || clearResp[0].Code != 'C' {
		pipeline.markBroken()
	}

	return resps, execErr
}

// Broken reports whether the underlying connection experienced a transport or
// framing failure and must not be reused.
func (client *Client) Broken() bool {

	client.mu.Lock()
	prefix := client.pipeline
	client.mu.Unlock()
	if prefix == nil {
		return false
	}

	return prefix.Broken()
}

// CreatedAt returns the time when the underlying TCP session was established,
// or the zero time if the client has not dialed yet.
func (client *Client) CreatedAt() time.Time {
	client.mu.Lock()
	defer client.mu.Unlock()
	return client.created
}

// Close terminates the IRRd session cleanly by sending !q\n (when healthy)
// before closing the TCP connection. Close is safe to call multiple times.
func (client *Client) Close() error {

	client.mu.Lock()
	if client.closed {
		client.mu.Unlock()
		return nil
	}

	client.closed = true
	conn := client.conn
	buffered := client.bw
	prefix := client.pipeline
	client.conn = nil
	client.bw = nil
	client.pipeline = nil
	client.mu.Unlock()

	if conn == nil {
		return nil
	}

	if prefix != nil && buffered != nil && prefix.mu.TryLock() {
		if !prefix.broken.Load() {
			sendQuit(conn, buffered)
			prefix.broken.Store(true)
		}

		prefix.mu.Unlock()
	}

	if err := conn.Close(); err != nil {
		return fmt.Errorf("close irrd connection: %w", err)
	}

	return nil
}

func sendQuit(conn net.Conn, buffered *bufio.Writer) {

	if err := conn.SetWriteDeadline(time.Now().Add(closeWriteTimeout)); err != nil {
		return
	}

	if _, err := buffered.WriteString("!q\n"); err != nil {
		return
	}

	if err := buffered.Flush(); err != nil {
		return
	}
}

func (client *Client) ensureConnected(ctx context.Context, sources []string) (*Pipeline, error) {

	client.mu.Lock()
	defer client.mu.Unlock()

	if client.closed {
		return nil, fmt.Errorf("%w: client closed", ErrPoolClosed)
	}

	canonSources, err := CanonicalSources(sources)
	if err != nil {
		return nil, err
	}

	if client.conn != nil && client.pipeline != nil &&
		!client.pipeline.Broken() && client.canonSources == canonSources {
		return client.pipeline, nil
	}

	if client.conn != nil {
		client.resetConnLocked()
	}

	normAddr, err := NormalizeAddr(client.addr)
	if err != nil {
		return nil, err
	}

	if !client.cfg.disableIdentify && client.cfg.identify != "" {
		if err = validateCommand(client.cfg.identify); err != nil {
			return nil, fmt.Errorf("invalid identify string: %w", err)
		}
	}

	var localTCP *net.TCPAddr
	if client.cfg.localAddr != "" {
		localTCP, err = parseLocalTCPAddr(client.cfg.localAddr)
		if err != nil {
			return nil, err
		}
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if client.cfg.dialTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, client.cfg.dialTimeout)
		defer cancel()
	}

	conn, reader, buffered, err := client.dialAndHandshake(dialCtx, normAddr, localTCP, canonSources)
	if err != nil {
		return nil, err
	}

	window := client.cfg.pipelineWindow
	if client.cfg.sequential {
		window = 1
	}

	pipeline := NewPipeline(conn, reader, buffered, window, client.cfg.maxPayloadBytes, client.cfg.ioTimeout)
	client.conn = conn
	client.bw = buffered
	client.pipeline = pipeline
	client.canonSources = canonSources
	client.created = time.Now()
	return pipeline, nil
}

func (client *Client) dialAndHandshake(
	dialCtx context.Context,
	normAddr string,
	localTCP *net.TCPAddr,
	canonSources string,
) (net.Conn, *bufio.Reader, *bufio.Writer, error) {

	dialer := &net.Dialer{
		Timeout:   client.cfg.dialTimeout,
		LocalAddr: localTCP,
	}

	conn, err := dialer.DialContext(dialCtx, "tcp", normAddr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("dial irrd %s: %w", normAddr, err)
	}

	tuneSendBuffer(conn)

	reader := bufio.NewReaderSize(conn, pipelineReadBufSize)
	buffered := bufio.NewWriterSize(conn, pipelineWriteBufSize)

	err = performHandshake(
		dialCtx, conn, reader, buffered, canonSources, client.cfg.identify, client.cfg.disableIdentify,
	)
	if err != nil {
		closeQuietly(conn)
		return nil, nil, nil, err
	}

	return conn, reader, buffered, nil
}

func (client *Client) resetConnLocked() {

	oldConn := client.conn
	oldBW := client.bw
	oldP := client.pipeline
	client.conn = nil
	client.bw = nil
	client.pipeline = nil
	client.canonSources = ""

	if oldP != nil && oldBW != nil && oldP.mu.TryLock() {
		if !oldP.broken.Load() {
			sendQuit(oldConn, oldBW)
			oldP.broken.Store(true)
		}

		oldP.mu.Unlock()
	}

	closeQuietly(oldConn)
}

func performHandshake(
	ctx context.Context,
	conn net.Conn,
	reader *bufio.Reader,
	buffered *bufio.Writer,
	canonSources, identify string,
	disableIdentify bool,
) (err error) {

	if dl, ok := ctx.Deadline(); ok {
		if dlErr := conn.SetDeadline(dl); dlErr != nil {
			return fmt.Errorf("set handshake deadline: %w", dlErr)
		}
	}

	stopCancel := context.AfterFunc(ctx, func() {
		if dlErr := conn.SetDeadline(time.Now()); dlErr != nil {
			return
		}
	})

	defer func() {

		if !stopCancel() && err == nil {
			err = ctx.Err()
		}

		if dlErr := conn.SetDeadline(time.Time{}); dlErr != nil && err == nil {
			err = dlErr
		}
	}()

	// 1. Enter persistent multi-command session mode (no server reply).
	if err := writeHandshakeLine(buffered, "!!"); err != nil {
		return fmt.Errorf("persistent mode handshake: %w", err)
	}

	// 2. Select ordered IRR sources when requested.
	if canonSources != "" {
		if err := handshakeSources(reader, buffered, canonSources); err != nil {
			return err
		}
	}

	// 3. Send client identification when enabled (reply consumed to stay in sync).
	if !disableIdentify && identify != "" {
		if err := handshakeIdentify(reader, buffered, identify); err != nil {
			return err
		}
	}

	return nil
}

func writeHandshakeLine(buffered *bufio.Writer, line string) error {

	if _, err := buffered.WriteString(line + "\n"); err != nil {
		return fmt.Errorf("write handshake line: %w", err)
	}

	if err := buffered.Flush(); err != nil {
		return fmt.Errorf("flush handshake line: %w", err)
	}

	return nil
}

func handshakeSources(reader *bufio.Reader, bw *bufio.Writer, canonSources string) error {

	cmd := "!s" + canonSources
	if err := writeHandshakeLine(bw, cmd); err != nil {
		return fmt.Errorf("send sources handshake: %w", err)
	}

	reply, err := readLineBounded(reader)
	if err != nil {
		return fmt.Errorf("read sources reply: %w", err)
	}

	if reply != "" && reply[0] == 'C' {
		return nil
	}

	msg := reply
	if len(reply) > 1 {
		msg = reply[1:]
	}

	return fmt.Errorf("%w %q: %w", ErrInvalidSource, canonSources, &ErrorProtocol{
		Code:    firstByteOrZero(reply),
		Command: cmd,
		Message: msg,
	})
}

func handshakeIdentify(reader *bufio.Reader, bw *bufio.Writer, identify string) error {

	if err := writeHandshakeLine(bw, "!n"+identify); err != nil {
		return fmt.Errorf("send identify handshake: %w", err)
	}

	if _, err := readLineBounded(reader); err != nil {
		return fmt.Errorf("read identify reply: %w", err)
	}

	return nil
}

func firstByteOrZero(raw string) byte {

	if raw == "" {
		return 0
	}

	return raw[0]
}

func closeQuietly(c io.Closer) {

	if err := c.Close(); err != nil {
		// Teardown error on an already-failed or evicted connection; safe to ignore.
		return
	}
}
