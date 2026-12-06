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
		addr: addr,
		cfg:  cfg,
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
func (c *Client) QueryBatch(ctx context.Context, req *BatchRequest) ([]Response, error) {

	if req == nil || len(req.Commands) == 0 {
		return nil, nil
	}

	sources := c.cfg.sources
	if len(req.Sources) > 0 {
		sources = req.Sources
	}

	p, err := c.ensureConnected(ctx, sources)
	if err != nil {
		return nil, err
	}

	window := c.cfg.pipelineWindow
	if c.cfg.sequential || req.Sequential {
		window = 1
	}

	if len(req.ExcludeSets) > 0 {
		return executeWithExcludeSets(ctx, p, req.ExcludeSets, req.Commands, window)
	}

	return p.ExecuteWithWindow(ctx, req.Commands, window)
}

func executeWithExcludeSets(ctx context.Context, p *Pipeline, excludeSets, commands []string, window int) ([]Response, error) {

	canonExcludes, err := CanonicalExcludeSets(excludeSets)
	if err != nil {
		return nil, err
	}

	if canonExcludes == "" {
		return p.ExecuteWithWindow(ctx, commands, window)
	}

	setResp, err := p.ExecuteWithWindow(ctx, []string{"!e" + canonExcludes}, 1)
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

	resps, execErr := p.ExecuteWithWindow(ctx, commands, window)
	clearResp, clearErr := p.ExecuteWithWindow(ctx, []string{"!e"}, 1)
	if clearErr != nil || len(clearResp) != 1 || clearResp[0].Code != 'C' {
		p.markBroken()
	}

	return resps, execErr
}

// Broken reports whether the underlying connection experienced a transport or
// framing failure and must not be reused.
func (c *Client) Broken() bool {

	c.mu.Lock()
	p := c.pipeline
	c.mu.Unlock()
	if p == nil {
		return false
	}

	return p.Broken()
}

// CreatedAt returns the time when the underlying TCP session was established,
// or the zero time if the client has not dialed yet.
func (c *Client) CreatedAt() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.created
}

// Close terminates the IRRd session cleanly by sending !q\n (when healthy)
// before closing the TCP connection. Close is safe to call multiple times.
func (c *Client) Close() error {

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}

	c.closed = true
	conn := c.conn
	bw := c.bw
	p := c.pipeline
	c.conn = nil
	c.bw = nil
	c.pipeline = nil
	c.mu.Unlock()

	if conn == nil {
		return nil
	}

	if p != nil && bw != nil && p.mu.TryLock() {
		if !p.broken {
			sendQuit(conn, bw)
			p.broken = true
		}

		p.mu.Unlock()
	}

	return conn.Close()
}

func sendQuit(conn net.Conn, bw *bufio.Writer) {

	if err := conn.SetWriteDeadline(time.Now().Add(closeWriteTimeout)); err != nil {
		return
	}

	if _, err := bw.WriteString("!q\n"); err != nil {
		return
	}

	if err := bw.Flush(); err != nil {
		return
	}
}

func (c *Client) ensureConnected(ctx context.Context, sources []string) (*Pipeline, error) {

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, fmt.Errorf("%w: client closed", ErrPoolClosed)
	}

	canonSources, err := CanonicalSources(sources)
	if err != nil {
		return nil, err
	}

	if c.conn != nil && c.pipeline != nil && (c.pipeline.Broken() || c.canonSources == canonSources) {
		return c.pipeline, nil
	}

	if c.conn != nil {
		c.resetConnLocked()
	}

	normAddr, err := NormalizeAddr(c.addr)
	if err != nil {
		return nil, err
	}

	if !c.cfg.disableIdentify && c.cfg.identify != "" {
		if err = validateCommand(c.cfg.identify); err != nil {
			return nil, fmt.Errorf("invalid identify string: %w", err)
		}
	}

	var localTCP *net.TCPAddr
	if c.cfg.localAddr != "" {
		localTCP, err = parseLocalTCPAddr(c.cfg.localAddr)
		if err != nil {
			return nil, err
		}
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if c.cfg.dialTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, c.cfg.dialTimeout)
		defer cancel()
	}

	dialer := &net.Dialer{
		Timeout:   c.cfg.dialTimeout,
		LocalAddr: localTCP,
	}

	conn, err := dialer.DialContext(dialCtx, "tcp", normAddr)
	if err != nil {
		return nil, fmt.Errorf("dial irrd %s: %w", normAddr, err)
	}

	tuneSendBuffer(conn)

	br := bufio.NewReaderSize(conn, pipelineReadBufSize)
	bw := bufio.NewWriterSize(conn, pipelineWriteBufSize)

	if err = performHandshake(dialCtx, conn, br, bw, canonSources, c.cfg.identify, c.cfg.disableIdentify); err != nil {
		closeQuietly(conn)
		return nil, err
	}

	window := c.cfg.pipelineWindow
	if c.cfg.sequential {
		window = 1
	}

	p := NewPipeline(conn, br, bw, window, c.cfg.maxPayloadBytes, c.cfg.ioTimeout)
	c.conn = conn
	c.bw = bw
	c.pipeline = p
	c.canonSources = canonSources
	c.created = time.Now()
	return p, nil
}

func (c *Client) resetConnLocked() {

	oldConn := c.conn
	oldBW := c.bw
	oldP := c.pipeline
	c.conn = nil
	c.bw = nil
	c.pipeline = nil
	c.canonSources = ""

	if oldP != nil && oldBW != nil && oldP.mu.TryLock() {
		if !oldP.broken {
			sendQuit(oldConn, oldBW)
			oldP.broken = true
		}

		oldP.mu.Unlock()
	}

	closeQuietly(oldConn)
}

func performHandshake(ctx context.Context, conn net.Conn, br *bufio.Reader, bw *bufio.Writer, canonSources, identify string, disableIdentify bool) (err error) {

	if dl, ok := ctx.Deadline(); ok {
		if dlErr := conn.SetDeadline(dl); dlErr != nil {
			return dlErr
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
	if err := writeHandshakeLine(bw, "!!"); err != nil {
		return fmt.Errorf("persistent mode handshake: %w", err)
	}

	// 2. Select ordered IRR sources when requested.
	if canonSources != "" {
		if err := handshakeSources(br, bw, canonSources); err != nil {
			return err
		}
	}

	// 3. Send client identification when enabled (reply consumed to stay in sync).
	if !disableIdentify && identify != "" {
		if err := handshakeIdentify(br, bw, identify); err != nil {
			return err
		}
	}

	return nil
}

func writeHandshakeLine(bw *bufio.Writer, line string) error {

	if _, err := bw.WriteString(line + "\n"); err != nil {
		return err
	}

	return bw.Flush()
}

func handshakeSources(br *bufio.Reader, bw *bufio.Writer, canonSources string) error {

	cmd := "!s" + canonSources
	if err := writeHandshakeLine(bw, cmd); err != nil {
		return fmt.Errorf("send sources handshake: %w", err)
	}

	reply, err := readLineBounded(br)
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

	return fmt.Errorf("%w %q: %w", ErrInvalidSource, canonSources, &ProtocolError{
		Code:    firstByteOrZero(reply),
		Command: cmd,
		Message: msg,
	})
}

func handshakeIdentify(br *bufio.Reader, bw *bufio.Writer, identify string) error {

	if err := writeHandshakeLine(bw, "!n"+identify); err != nil {
		return fmt.Errorf("send identify handshake: %w", err)
	}

	if _, err := readLineBounded(br); err != nil {
		return fmt.Errorf("read identify reply: %w", err)
	}

	return nil
}

func firstByteOrZero(s string) byte {
	if s == "" {
		return 0
	}

	return s[0]
}

func closeQuietly(c io.Closer) {
	if err := c.Close(); err != nil {
		// Teardown error on an already-failed or evicted connection; safe to ignore.
		return
	}
}
