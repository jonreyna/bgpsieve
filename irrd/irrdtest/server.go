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
	listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen mock irrd: %w", err)
	}

	server := &Server{
		ln:       listener,
		fixtures: make(map[fixtureKey][]string),
		conns:    make(map[net.Conn]struct{}),
	}

	server.wg.Add(1)
	go server.acceptLoop()
	return server, nil
}

// Addr returns the listener's host:port address (for example, "127.0.0.1:54321").
func (server *Server) Addr() string {
	return server.ln.Addr().String()
}

// SetFixture registers tokens to return for (source, query).
// Pass source == "" to register a default fixture used when no source filter is
// active or as fallback. Query keys are matched case-insensitively.
func (server *Server) SetFixture(source, query string, tokens ...string) {

	server.mu.Lock()
	defer server.mu.Unlock()
	k := fixtureKey{
		source: strings.ToUpper(strings.TrimSpace(source)),
		query:  strings.ToUpper(strings.TrimSpace(query)),
	}

	server.fixtures[k] = append([]string(nil), tokens...)
}

// SetRouteObject registers an RPSL route or route6 object under source. Like
// IRRd 4, the server keys the object by its prefix and origin together.
// "!r<prefix>,L" returns every object that equals or covers the prefix, and
// "!mroute,<prefix><origin>" (or "!mroute6,") returns the object with that
// key, while a key without the origin is not found. A fixture set with
// [Server.SetFixture] for the same command takes precedence.
func (server *Server) SetRouteObject(source, rpsl string) error {

	obj, err := parseRouteObject(source, rpsl)
	if err != nil {
		return err
	}

	server.mu.Lock()
	defer server.mu.Unlock()
	server.routes = append(server.routes, obj)
	return nil
}

// SetFaults replaces the server's active fault injection configuration.
func (server *Server) SetFaults(cfg FaultConfig) {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.faults = cfg
}

// RecordedQueries returns a copy of all wire commands received by the server
// across all connections in receipt order.
func (server *Server) RecordedQueries() []string {
	server.mu.Lock()
	defer server.mu.Unlock()
	return append([]string(nil), server.queries...)
}

// ResetRecordedQueries clears all previously recorded wire commands.
func (server *Server) ResetRecordedQueries() {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.queries = nil
}

// ConnectionCount returns the total number of TCP connections accepted by s.
func (server *Server) ConnectionCount() int {
	return int(server.connCount.Load())
}

// Close shuts down the listener and closes all active client connections,
// blocking until every handler goroutine has exited.
func (server *Server) Close() error {

	server.mu.Lock()
	if server.closed {
		server.mu.Unlock()
		return nil
	}

	server.closed = true
	conns := make([]net.Conn, 0, len(server.conns))
	for conn := range server.conns {
		conns = append(conns, conn)
	}

	server.mu.Unlock()

	var firstErr error
	for _, conn := range conns {
		if err := conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if err := server.ln.Close(); err != nil && firstErr == nil {
		firstErr = err
	}

	server.wg.Wait()
	return firstErr
}

func (server *Server) acceptLoop() {

	defer server.wg.Done()
	for {
		conn, err := server.ln.Accept()
		if err != nil {
			return
		}

		server.connCount.Add(1)
		server.mu.Lock()
		if server.closed {
			server.mu.Unlock()
			closeConnIgnoreErr(conn)
			return
		}

		server.conns[conn] = struct{}{}
		server.mu.Unlock()

		server.wg.Add(1)
		go server.handleConn(conn)
	}
}

func (server *Server) handleConn(conn net.Conn) {

	defer server.wg.Done()
	defer func() {

		server.mu.Lock()
		delete(server.conns, conn)
		server.mu.Unlock()
		closeConnIgnoreErr(conn)
	}()

	reader := bufio.NewReader(conn)
	var (
		activeSources []string
		excludedSets  []string
	)

	for {
		rawLine, err := reader.ReadString('\n')
		if err != nil {
			return
		}

		cmd := strings.TrimRight(rawLine, "\r\n")
		server.recordQuery(cmd)
		if !server.dispatchCommand(conn, cmd, &activeSources, &excludedSets) {
			return
		}
	}
}

func (server *Server) dispatchCommand(conn net.Conn, cmd string, activeSources, excludedSets *[]string) bool {

	switch {
	case cmd == "!!":
		return true

	case cmd == "!q":
		return false

	case strings.HasPrefix(cmd, "!s"):
		return server.writeBytes(conn, []byte(server.handleSources(cmd[2:], activeSources))) == nil

	case strings.HasPrefix(cmd, "!e"):
		return server.writeBytes(conn, []byte(server.handleExclude(cmd[2:], excludedSets))) == nil

	case strings.HasPrefix(cmd, "!n"):
		return server.writeBytes(conn, []byte("C\n")) == nil

	default:
		return server.handleQuery(conn, cmd, *activeSources, *excludedSets)
	}
}

func (server *Server) handleExclude(raw string, excludedSets *[]string) string {

	server.mu.Lock()
	disabled := server.faults.DisableEQuery
	server.mu.Unlock()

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

func (server *Server) handleSources(raw string, activeSources *[]string) string {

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

	server.mu.Lock()
	rejectMap := server.faults.RejectSources
	server.mu.Unlock()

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

func (server *Server) handleQuery(conn net.Conn, cmd string, activeSources, excludedSets []string) bool {

	server.mu.Lock()
	faults := server.faults
	server.mu.Unlock()

	if faults.PipelineDelay > 0 {
		time.Sleep(faults.PipelineDelay)
	}

	if rawReply, ok := faults.ErrorReplies[cmd]; ok {
		return server.writeBytes(conn, []byte(rawReply+"\n")) == nil
	}

	if reply, handled := checkAQuerySpecialReply(cmd, faults.DisableAQuery); handled {
		return server.writeBytes(conn, []byte(reply)) == nil
	}

	tokens, found := server.lookupTokens(cmd, activeSources, excludedSets)
	if !found {
		return server.writeBytes(conn, []byte("D\n")) == nil
	}

	if len(tokens) == 0 {
		return server.writeBytes(conn, []byte("C\n")) == nil
	}

	if faults.InjectMalformedA != "" {
		if err := server.writeBytes(conn, []byte(faults.InjectMalformedA)); err != nil {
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
		const halfDivisor = 2
		half := max(len(payload)/halfDivisor, 1)
		if err := server.writeBytes(conn, []byte(header+payload[:half])); err != nil {
			return false
		}

		return false
	}

	wire := header + payload + "C\n"
	return server.writeBytes(conn, []byte(wire)) == nil
}

func (server *Server) lookupTokens(cmd string, activeSources, excludedSets []string) ([]string, bool) {

	server.mu.Lock()
	defer server.mu.Unlock()

	query := strings.ToUpper(strings.TrimSpace(cmd))

	if len(query) > 3 && strings.HasPrefix(query, "!A") && (query[2] == '4' || query[2] == '6') {
		if toks, ok := server.lookupDirectLocked(query, activeSources, true); ok {
			return toks, true
		}

		return server.expandAQueryLocked(query[3:], query[2] == '6', activeSources, excludedSets)
	}

	if strings.HasPrefix(query, "!R") && strings.HasSuffix(query, ",O") {
		if toks, ok := server.lookupDirectLocked(query, activeSources, false); ok {
			return toks, true
		}

		return server.lookupRouteOriginsLocked(query[2:len(query)-2], activeSources)
	}

	if (strings.HasPrefix(query, "!R") && strings.HasSuffix(query, ",L")) || strings.HasPrefix(query, "!M") {
		if toks, ok := server.lookupDirectLocked(query, activeSources, false); ok {
			return toks, true
		}

		return server.lookupRouteObjectsLocked(query, activeSources)
	}

	if len(excludedSets) > 0 && strings.HasPrefix(query, "!I") && strings.HasSuffix(query, ",1") {
		setName := query[2 : len(query)-2]
		if toks, ok := server.expandSetMembersLocked(setName, activeSources, excludedSets); ok {
			return toks, true
		}
	}

	return server.lookupDirectLocked(query, activeSources, strings.HasPrefix(query, "!I"))
}

func (server *Server) lookupDirectLocked(query string, activeSources []string, shadowBySource bool) ([]string, bool) {

	if len(activeSources) == 0 {
		toks, ok := server.fixtures[fixtureKey{source: "", query: query}]
		return toks, ok
	}

	if shadowBySource {
		for _, src := range activeSources {
			if toks, ok := server.fixtures[fixtureKey{source: src, query: query}]; ok {
				return toks, true
			}
		}

		toks, ok := server.fixtures[fixtureKey{source: "", query: query}]
		return toks, ok
	}

	var (
		combined []string
		found    bool
	)

	for _, src := range activeSources {
		if toks, ok := server.fixtures[fixtureKey{source: src, query: query}]; ok {
			found = true
			combined = append(combined, toks...)
		}
	}

	if found {
		return combined, true
	}

	toks, ok := server.fixtures[fixtureKey{source: "", query: query}]
	return toks, ok
}

func (server *Server) lookupRouteOriginsLocked(prefixUpper string, activeSources []string) ([]string, bool) {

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
	for key, routes := range server.fixtures {
		if !allowedSource(key.source) {
			continue
		}

		var asnNum string
		switch {
		case strings.HasPrefix(key.query, "!GAS"):
			asnNum = key.query[4:]

		case strings.HasPrefix(key.query, "!6AS"):
			asnNum = key.query[4:]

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
func (server *Server) lookupRouteObjectsLocked(query string, activeSources []string) ([]string, bool) {

	var match func(*routeObject) bool
	if strings.HasPrefix(query, "!M") {
		class, key, _ := strings.Cut(query[2:], ",")
		match = func(o *routeObject) bool { return o.class == class && o.key() == key }
	} else {
		p, err := netip.ParsePrefix(query[2 : len(query)-2])
		if err != nil {
			return nil, false
		}

		match = func(o *routeObject) bool { return o.covers(p) }
	}

	var (
		tokens []string
		found  bool
	)

	for i := range server.routes {
		if o := &server.routes[i]; o.inSources(activeSources) && match(o) {
			found = true
			tokens = append(tokens, o.tokens...)
		}
	}

	return tokens, found
}

func (server *Server) expandAQueryLocked(
	setName string,
	ipv6 bool,
	activeSources, excludedSets []string,
) ([]string, bool) {

	members, found := server.expandSetMembersLocked(setName, activeSources, excludedSets)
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
		routes, ok := server.lookupDirectLocked(routeCmd, activeSources, false)
		if !ok {
			continue
		}

		for _, request := range routes {
			if _, dup := seen[request]; dup {
				continue
			}

			seen[request] = struct{}{}
			out = append(out, request)
		}
	}

	return out, true
}

func (server *Server) expandSetMembersLocked(rootSet string, activeSources, excludedSets []string) ([]string, bool) {

	excluded := make(map[string]struct{}, len(excludedSets))
	for _, ex := range excludedSets {
		excluded[strings.ToUpper(ex)] = struct{}{}
	}

	// Prefer non-recursive BFS over !i<SET> fixtures when present (so exclusions
	// and nested sets are evaluated accurately); otherwise fall back to !i<SET>,1.
	rootNonRec, hasNonRec := server.lookupDirectLocked("!I"+rootSet, activeSources, true)
	if !hasNonRec {
		toks, ok := server.lookupDirectLocked("!I"+rootSet+",1", activeSources, true)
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
		server.processSetBatchLocked(batch, activeSources, excluded, visited, seenMember, &queue, &out)
	}

	return out, true
}

func (server *Server) processSetBatchLocked(
	batch, activeSources []string,
	excluded, visited, seenMember map[string]struct{},
	queue *[][]string,
	out *[]string,
) {

	for _, tok := range batch {
		upper := strings.ToUpper(tok)
		if isSetLikeToken(upper) {
			server.enqueueSubSetLocked(upper, activeSources, excluded, visited, queue)
			continue
		}

		if _, dup := seenMember[upper]; dup {
			continue
		}

		seenMember[upper] = struct{}{}
		*out = append(*out, tok)
	}
}

func (server *Server) enqueueSubSetLocked(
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
	if sub, ok := server.lookupDirectLocked("!I"+upper, activeSources, true); ok {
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

func (server *Server) recordQuery(cmd string) {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.queries = append(server.queries, cmd)
}

func (server *Server) writeBytes(conn net.Conn, data []byte) error {

	server.mu.Lock()
	chunk := server.faults.ChunkSize
	server.mu.Unlock()

	if chunk <= 0 || chunk >= len(data) {
		if _, err := conn.Write(data); err != nil {
			return fmt.Errorf("write mock irrd response: %w", err)
		}

		return nil
	}

	for offset := 0; offset < len(data); offset += chunk {
		end := min(offset+chunk, len(data))
		if _, err := conn.Write(data[offset:end]); err != nil {
			return fmt.Errorf("write mock irrd chunk: %w", err)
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
