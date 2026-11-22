package irrdtest

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type fixtureKey struct {
	source string
	query  string
}

// Server is a deterministic in-process mock IRRd TCP server speaking the
// persistent IRRd wire protocol (!!, !s, !n, !i, !gas, !6as, !q).
type Server struct {
	ln net.Listener

	mu       sync.Mutex
	fixtures map[fixtureKey][]string
	faults   FaultConfig
	queries  []string
	conns    map[net.Conn]struct{}
	closed   bool

	connCount atomic.Int64
	wg        sync.WaitGroup
}

// NewServer starts a mock IRRd TCP server bound to 127.0.0.1 on an ephemeral
// port. Call [Server.Close] to stop the server and wait for active sessions.
func NewServer() (*Server, error) {

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen mock irrd: %w", err)
	}

	s := &Server{
		ln:       ln,
		fixtures: make(map[fixtureKey][]string),
		conns:    make(map[net.Conn]struct{}),
	}

	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns the listener's host:port address (for example, "127.0.0.1:54321").
func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

// SetFixture registers tokens to return for (source, query).
// Pass source == "" to register a default fixture used when no source filter is
// active or as fallback. Query keys are matched case-insensitively.
func (s *Server) SetFixture(source, query string, tokens ...string) {

	s.mu.Lock()
	defer s.mu.Unlock()
	k := fixtureKey{
		source: strings.ToUpper(strings.TrimSpace(source)),
		query:  strings.ToUpper(strings.TrimSpace(query)),
	}

	s.fixtures[k] = append([]string(nil), tokens...)
}

// SetFaults replaces the server's active fault injection configuration.
func (s *Server) SetFaults(cfg FaultConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = cfg
}

// RecordedQueries returns a copy of all wire commands received by the server
// across all connections in receipt order.
func (s *Server) RecordedQueries() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.queries...)
}

// ResetRecordedQueries clears all previously recorded wire commands.
func (s *Server) ResetRecordedQueries() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = nil
}

// ConnectionCount returns the total number of TCP connections accepted by s.
func (s *Server) ConnectionCount() int {
	return int(s.connCount.Load())
}

// Close shuts down the listener and closes all active client connections,
// blocking until every handler goroutine has exited.
func (s *Server) Close() error {

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}

	s.closed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}

	s.mu.Unlock()

	var firstErr error
	for _, conn := range conns {
		if err := conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if err := s.ln.Close(); err != nil && firstErr == nil {
		firstErr = err
	}

	s.wg.Wait()
	return firstErr
}

func (s *Server) acceptLoop() {

	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}

		s.connCount.Add(1)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			closeConnIgnoreErr(conn)
			return
		}

		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {

	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		closeConnIgnoreErr(conn)
	}()

	br := bufio.NewReader(conn)
	var activeSources []string

	for {
		rawLine, err := br.ReadString('\n')
		if err != nil {
			return
		}

		cmd := strings.TrimRight(rawLine, "\r\n")
		s.recordQuery(cmd)

		if cmd == "!!" {
			continue
		}

		if cmd == "!q" {
			return
		}

		if strings.HasPrefix(cmd, "!s") {
			reply := s.handleSources(cmd[2:], &activeSources)
			if err = s.writeBytes(conn, []byte(reply)); err != nil {
				return
			}

			continue
		}

		if strings.HasPrefix(cmd, "!n") {
			if err = s.writeBytes(conn, []byte("C\n")); err != nil {
				return
			}

			continue
		}

		if !s.handleQuery(conn, cmd, activeSources) {
			return
		}
	}
}

func (s *Server) handleSources(raw string, activeSources *[]string) string {

	s.mu.Lock()
	rejectMap := s.faults.RejectSources
	s.mu.Unlock()

	upper := strings.ToUpper(strings.TrimSpace(raw))
	if msg, bad := rejectMap[upper]; bad {
		return "F " + msg + "\n"
	}

	var parsed []string
	for part := range strings.SplitSeq(upper, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			parsed = append(parsed, part)
		}
	}

	*activeSources = parsed
	return "C\n"
}

func (s *Server) handleQuery(conn net.Conn, cmd string, activeSources []string) bool {

	s.mu.Lock()
	faults := s.faults
	s.mu.Unlock()

	if faults.PipelineDelay > 0 {
		time.Sleep(faults.PipelineDelay)
	}

	if rawReply, ok := faults.ErrorReplies[cmd]; ok {
		return s.writeBytes(conn, []byte(rawReply+"\n")) == nil
	}

	tokens, found := s.lookupTokens(cmd, activeSources)
	if !found {
		return s.writeBytes(conn, []byte("D\n")) == nil
	}

	if len(tokens) == 0 {
		return s.writeBytes(conn, []byte("C\n")) == nil
	}

	if faults.InjectMalformedA != "" {
		if err := s.writeBytes(conn, []byte(faults.InjectMalformedA)); err != nil {
			return false
		}

		return false
	}

	var payload string
	if faults.ExtraSpaces {
		payload = "  " + strings.Join(tokens, "   ") + "  \n"
	} else {
		payload = strings.Join(tokens, " ") + "\n"
	}

	header := fmt.Sprintf("A%d\n", len(payload))
	if faults.DropMidPayload {
		half := max(len(payload)/2, 1)
		if err := s.writeBytes(conn, []byte(header+payload[:half])); err != nil {
			return false
		}

		return false
	}

	wire := header + payload + "C\n"
	return s.writeBytes(conn, []byte(wire)) == nil
}

func (s *Server) lookupTokens(cmd string, activeSources []string) ([]string, bool) {

	s.mu.Lock()
	defer s.mu.Unlock()

	q := strings.ToUpper(strings.TrimSpace(cmd))

	if len(activeSources) == 0 {
		toks, ok := s.fixtures[fixtureKey{source: "", query: q}]
		return toks, ok
	}

	// For !i object lookups, IRRd shadows by source priority (first matching source wins).
	if strings.HasPrefix(q, "!I") {
		for _, src := range activeSources {
			if toks, ok := s.fixtures[fixtureKey{source: src, query: q}]; ok {
				return toks, true
			}
		}

		toks, ok := s.fixtures[fixtureKey{source: "", query: q}]
		return toks, ok
	}

	// For !gas / !6as prefix lookups, union across configured sources in order.
	var (
		combined []string
		found    bool
	)

	for _, src := range activeSources {
		if toks, ok := s.fixtures[fixtureKey{source: src, query: q}]; ok {
			found = true
			combined = append(combined, toks...)
		}
	}

	if found {
		return combined, true
	}

	toks, ok := s.fixtures[fixtureKey{source: "", query: q}]
	return toks, ok
}

func (s *Server) recordQuery(cmd string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, cmd)
}

func (s *Server) writeBytes(conn net.Conn, data []byte) error {

	s.mu.Lock()
	chunk := s.faults.ChunkSize
	s.mu.Unlock()

	if chunk <= 0 || chunk >= len(data) {
		_, err := conn.Write(data)
		return err
	}

	for offset := 0; offset < len(data); offset += chunk {
		end := min(offset+chunk, len(data))
		if _, err := conn.Write(data[offset:end]); err != nil {
			return err
		}
	}

	return nil
}

func closeConnIgnoreErr(conn net.Conn) {
	if err := conn.Close(); err != nil {
		// Mock server teardown may race with client disconnect; safe to ignore.
		return
	}
}
