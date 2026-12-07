package irrdtest

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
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
// persistent IRRd wire protocol (!!, !s, !n, !e, !i, !a, !gas, !6as, !r, !m, !q).
type Server struct {
	ln net.Listener

	mu       sync.Mutex
	fixtures map[fixtureKey][]string
	routes   []routeObject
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

// SetRouteObject registers an RPSL route or route6 object under source. Like
// IRRd 4, the server keys the object by its prefix and origin together.
// "!r<prefix>,L" returns every object that equals or covers the prefix, and
// "!mroute,<prefix><origin>" (or "!mroute6,") returns the object with that
// key, while a key without the origin is not found. A fixture set with
// [Server.SetFixture] for the same command takes precedence.
func (s *Server) SetRouteObject(source, rpsl string) error {

	obj, err := parseRouteObject(source, rpsl)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes = append(s.routes, obj)
	return nil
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
	var (
		activeSources []string
		excludedSets  []string
	)

	for {
		rawLine, err := br.ReadString('\n')
		if err != nil {
			return
		}

		cmd := strings.TrimRight(rawLine, "\r\n")
		s.recordQuery(cmd)
		if !s.dispatchCommand(conn, cmd, &activeSources, &excludedSets) {
			return
		}
	}
}

func (s *Server) dispatchCommand(conn net.Conn, cmd string, activeSources, excludedSets *[]string) bool {

	switch {
	case cmd == "!!":
		return true

	case cmd == "!q":
		return false

	case strings.HasPrefix(cmd, "!s"):
		return s.writeBytes(conn, []byte(s.handleSources(cmd[2:], activeSources))) == nil

	case strings.HasPrefix(cmd, "!e"):
		return s.writeBytes(conn, []byte(s.handleExclude(cmd[2:], excludedSets))) == nil

	case strings.HasPrefix(cmd, "!n"):
		return s.writeBytes(conn, []byte("C\n")) == nil

	default:
		return s.handleQuery(conn, cmd, *activeSources, *excludedSets)
	}
}

func (s *Server) handleExclude(raw string, excludedSets *[]string) string {

	s.mu.Lock()
	disabled := s.faults.DisableEQuery
	s.mu.Unlock()

	if disabled {
		return "F Unrecognised command: e\n"
	}

	param := strings.TrimSpace(raw)
	if param == "-lc" {
		if len(*excludedSets) == 0 {
			return "C\n"
		}

		payload := strings.Join(*excludedSets, ",") + "\n"
		return fmt.Sprintf("A%d\n%sC\n", len(payload), payload)
	}

	if param == "" {
		*excludedSets = nil
		return "C\n"
	}

	var parsed []string
	for part := range strings.SplitSeq(strings.ToUpper(param), ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			parsed = append(parsed, part)
		}
	}

	*excludedSets = parsed
	return "C\n"
}

func (s *Server) handleSources(raw string, activeSources *[]string) string {

	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "-lc") {
		payload := "-*"
		if len(*activeSources) > 0 {
			payload = strings.Join(*activeSources, ",")
		}

		return fmt.Sprintf("A%d\n%s\nC\n", len(payload)+1, payload)
	}

	if trimmed == "-*" {
		*activeSources = nil
		return "C\n"
	}

	s.mu.Lock()
	rejectMap := s.faults.RejectSources
	s.mu.Unlock()

	upper := strings.ToUpper(trimmed)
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

func (s *Server) handleQuery(conn net.Conn, cmd string, activeSources, excludedSets []string) bool {

	s.mu.Lock()
	faults := s.faults
	s.mu.Unlock()

	if faults.PipelineDelay > 0 {
		time.Sleep(faults.PipelineDelay)
	}

	if rawReply, ok := faults.ErrorReplies[cmd]; ok {
		return s.writeBytes(conn, []byte(rawReply+"\n")) == nil
	}

	if reply, handled := checkAQuerySpecialReply(cmd, faults.DisableAQuery); handled {
		return s.writeBytes(conn, []byte(reply)) == nil
	}

	tokens, found := s.lookupTokens(cmd, activeSources, excludedSets)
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

func (s *Server) lookupTokens(cmd string, activeSources, excludedSets []string) ([]string, bool) {

	s.mu.Lock()
	defer s.mu.Unlock()

	q := strings.ToUpper(strings.TrimSpace(cmd))

	if len(q) > 3 && strings.HasPrefix(q, "!A") && (q[2] == '4' || q[2] == '6') {
		if toks, ok := s.lookupDirectLocked(q, activeSources, true); ok {
			return toks, true
		}

		return s.expandAQueryLocked(q[3:], q[2] == '6', activeSources, excludedSets)
	}

	if strings.HasPrefix(q, "!R") && strings.HasSuffix(q, ",O") {
		if toks, ok := s.lookupDirectLocked(q, activeSources, false); ok {
			return toks, true
		}

		return s.lookupRouteOriginsLocked(q[2:len(q)-2], activeSources)
	}

	if (strings.HasPrefix(q, "!R") && strings.HasSuffix(q, ",L")) || strings.HasPrefix(q, "!M") {
		if toks, ok := s.lookupDirectLocked(q, activeSources, false); ok {
			return toks, true
		}

		return s.lookupRouteObjectsLocked(q, activeSources)
	}

	if len(excludedSets) > 0 && strings.HasPrefix(q, "!I") && strings.HasSuffix(q, ",1") {
		setName := q[2 : len(q)-2]
		if toks, ok := s.expandSetMembersLocked(setName, activeSources, excludedSets); ok {
			return toks, true
		}
	}

	return s.lookupDirectLocked(q, activeSources, strings.HasPrefix(q, "!I"))
}

func (s *Server) lookupDirectLocked(q string, activeSources []string, shadowBySource bool) ([]string, bool) {

	if len(activeSources) == 0 {
		toks, ok := s.fixtures[fixtureKey{source: "", query: q}]
		return toks, ok
	}

	if shadowBySource {
		for _, src := range activeSources {
			if toks, ok := s.fixtures[fixtureKey{source: src, query: q}]; ok {
				return toks, true
			}
		}

		toks, ok := s.fixtures[fixtureKey{source: "", query: q}]
		return toks, ok
	}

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

func (s *Server) lookupRouteOriginsLocked(prefixUpper string, activeSources []string) ([]string, bool) {

	allowedSource := func(src string) bool {
		if len(activeSources) == 0 {
			return src == ""
		}

		if src == "" {
			return true
		}

		return slices.Contains(activeSources, src)
	}

	var origins []string
	for k, routes := range s.fixtures {
		if !allowedSource(k.source) {
			continue
		}

		var asnNum string
		switch {
		case strings.HasPrefix(k.query, "!GAS"):
			asnNum = k.query[4:]

		case strings.HasPrefix(k.query, "!6AS"):
			asnNum = k.query[4:]

		default:
			continue
		}

		for _, r := range routes {
			if strings.EqualFold(r, prefixUpper) {
				tok := "AS" + asnNum
				if !slices.Contains(origins, tok) {
					origins = append(origins, tok)
				}
			}
		}
	}

	if len(origins) == 0 {
		return nil, false
	}

	slices.Sort(origins)
	return origins, true
}

// lookupRouteObjectsLocked answers "!r<prefix>,L" and "!m<class>,<key>" from
// the objects registered with [Server.SetRouteObject].
func (s *Server) lookupRouteObjectsLocked(q string, activeSources []string) ([]string, bool) {

	var match func(*routeObject) bool
	if strings.HasPrefix(q, "!M") {
		class, key, _ := strings.Cut(q[2:], ",")
		match = func(o *routeObject) bool { return o.class == class && o.key() == key }
	} else {
		p, err := netip.ParsePrefix(q[2 : len(q)-2])
		if err != nil {
			return nil, false
		}

		match = func(o *routeObject) bool { return o.covers(p) }
	}

	var (
		tokens []string
		found  bool
	)

	for i := range s.routes {
		if o := &s.routes[i]; o.inSources(activeSources) && match(o) {
			found = true
			tokens = append(tokens, o.tokens...)
		}
	}

	return tokens, found
}

func (s *Server) expandAQueryLocked(setName string, ipv6 bool, activeSources, excludedSets []string) ([]string, bool) {

	members, found := s.expandSetMembersLocked(setName, activeSources, excludedSets)
	if !found {
		return nil, false
	}

	prefixCmd := "!GAS"
	if ipv6 {
		prefixCmd = "!6AS"
	}

	seen := make(map[string]struct{})
	var out []string
	for _, member := range members {
		upper := strings.ToUpper(member)
		if !strings.HasPrefix(upper, "AS") || strings.ContainsAny(upper, "-:") {
			continue
		}

		routeCmd := prefixCmd + upper[2:]
		routes, ok := s.lookupDirectLocked(routeCmd, activeSources, false)
		if !ok {
			continue
		}

		for _, r := range routes {
			if _, dup := seen[r]; dup {
				continue
			}

			seen[r] = struct{}{}
			out = append(out, r)
		}
	}

	return out, true
}

func (s *Server) expandSetMembersLocked(rootSet string, activeSources, excludedSets []string) ([]string, bool) {

	excluded := make(map[string]struct{}, len(excludedSets))
	for _, ex := range excludedSets {
		excluded[strings.ToUpper(ex)] = struct{}{}
	}

	// Prefer non-recursive BFS over !i<SET> fixtures when present (so exclusions
	// and nested sets are evaluated accurately); otherwise fall back to !i<SET>,1.
	rootNonRec, hasNonRec := s.lookupDirectLocked("!I"+rootSet, activeSources, true)
	if !hasNonRec {
		toks, ok := s.lookupDirectLocked("!I"+rootSet+",1", activeSources, true)
		if !ok {
			return nil, false
		}

		return filterExcludedTokens(toks, excluded), true
	}

	visited := map[string]struct{}{rootSet: {}}
	queue := [][]string{rootNonRec}
	seenMember := make(map[string]struct{})
	var out []string

	for len(queue) > 0 {
		batch := queue[0]
		queue = queue[1:]
		s.processSetBatchLocked(batch, activeSources, excluded, visited, seenMember, &queue, &out)
	}

	return out, true
}

func (s *Server) processSetBatchLocked(
	batch, activeSources []string,
	excluded, visited, seenMember map[string]struct{},
	queue *[][]string,
	out *[]string,
) {

	for _, tok := range batch {
		upper := strings.ToUpper(tok)
		if isSetLikeToken(upper) {
			s.enqueueSubSetLocked(upper, activeSources, excluded, visited, queue)
			continue
		}

		if _, dup := seenMember[upper]; dup {
			continue
		}

		seenMember[upper] = struct{}{}
		*out = append(*out, tok)
	}
}

func (s *Server) enqueueSubSetLocked(
	upper string,
	activeSources []string,
	excluded, visited map[string]struct{},
	queue *[][]string,
) {

	if _, isEx := excluded[upper]; isEx {
		return
	}

	if _, seen := visited[upper]; seen {
		return
	}

	visited[upper] = struct{}{}
	if sub, ok := s.lookupDirectLocked("!I"+upper, activeSources, true); ok {
		*queue = append(*queue, sub)
	}
}

func checkAQuerySpecialReply(cmd string, disabled bool) (string, bool) {

	if strings.EqualFold(cmd, "!a") || strings.EqualFold(cmd, "!a4") || strings.EqualFold(cmd, "!a6") {
		if disabled {
			return "F Unrecognised command: a\n", true
		}

		return "F Missing required set name for A query\n", true
	}

	if len(cmd) > 3 && strings.EqualFold(cmd[:2], "!a") && (cmd[2] == '4' || cmd[2] == '6') && disabled {
		return "F Unrecognised command: a\n", true
	}

	return "", false
}

func filterExcludedTokens(toks []string, excluded map[string]struct{}) []string {

	if len(excluded) == 0 {
		return toks
	}

	out := make([]string, 0, len(toks))
	for _, tok := range toks {
		if _, isEx := excluded[strings.ToUpper(tok)]; isEx {
			continue
		}

		out = append(out, tok)
	}

	return out
}

func isSetLikeToken(upper string) bool {
	if strings.HasPrefix(upper, "AS-") || strings.HasPrefix(upper, "RS-") {
		return true
	}

	if idx := strings.IndexByte(upper, ':'); idx > 0 {
		rest := upper[idx+1:]
		return strings.HasPrefix(rest, "AS-") || strings.HasPrefix(rest, "RS-")
	}

	return false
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
