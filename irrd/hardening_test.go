package irrd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestClientSourceChangeReconnectsWithoutBleed(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })

	srv.SetFixture("RIPE", "!gas20597", "81.9.0.0/24")
	srv.SetFixture("RADB", "!gas20597", "198.51.100.0/24")

	client := NewClient(srv.Addr(), WithSources("RIPE"), WithDialTimeout(2*time.Second))
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()
	res1, err := client.QueryBatch(ctx, &BatchRequest{
		Sources:  []string{"RIPE"},
		Commands: []string{"!gas20597"},
	})

	if err != nil {
		t.Fatalf("RIPE query: %v", err)
	}

	if len(res1) != 1 || len(res1[0].Tokens) != 1 || res1[0].Tokens[0] != "81.9.0.0/24" {
		t.Fatalf("RIPE tokens = %v, want [81.9.0.0/24]", res1[0].Tokens)
	}

	// Switching sources on the same Client must redial rather than silently
	// reusing the !sRIPE session.
	res2, err := client.QueryBatch(ctx, &BatchRequest{
		Sources:  []string{"RADB"},
		Commands: []string{"!gas20597"},
	})

	if err != nil {
		t.Fatalf("RADB query: %v", err)
	}

	if len(res2) != 1 || len(res2[0].Tokens) != 1 || res2[0].Tokens[0] != "198.51.100.0/24" {
		t.Fatalf("RADB tokens = %v, want [198.51.100.0/24]", res2[0].Tokens)
	}
}

func TestPoolRetriesOnceOnStaleClosedIdleConn(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })
	srv.SetFixture("", "!gas20597", "81.9.0.0/24")

	pool := NewPool(&PoolConfig{
		MaxIdlePerKey: 2,
		MaxTotalConns: 4,
		DialTimeout:   2 * time.Second,
		IOTimeout:     2 * time.Second,
	})

	t.Cleanup(func() { _ = pool.Close() })

	ctx := context.Background()
	// First call populates an idle pooled connection.
	res1, err := pool.QueryBatch(ctx, &BatchRequest{
		Backend:  "mock",
		Addr:     srv.Addr(),
		Commands: []string{"!gas20597"},
	})

	if err != nil || len(res1) != 1 {
		t.Fatalf("first query: res=%v err=%v", res1, err)
	}

	// Force the idle TCP socket closed underneath the pool to simulate a server
	// idle-timeout drop (30-60s on public IRRd servers).
	pool.mu.Lock()
	for _, listSlice := range pool.buckets {
		for _, pc := range listSlice {
			if pc.client.conn != nil {
				_ = pc.client.conn.Close()
			}
		}
	}

	pool.mu.Unlock()

	// Next call must transparently retry once on a fresh dial and succeed.
	res2, err := pool.QueryBatch(ctx, &BatchRequest{
		Backend:  "mock",
		Addr:     srv.Addr(),
		Commands: []string{"!gas20597"},
	})

	if err != nil || len(res2) != 1 || len(res2[0].Tokens) != 1 || res2[0].Tokens[0] != "81.9.0.0/24" {
		t.Fatalf("stale-conn retry failed: res=%v err=%v", res2, err)
	}
}

type failClearDeadlineConn struct {
	net.Conn
}

func (conn *failClearDeadlineConn) SetDeadline(target time.Time) error {

	if target.IsZero() {
		return errors.New("injected clear deadline failure")
	}

	return conn.Conn.SetDeadline(target)
}

func TestPoolReturnsResponsesWhenBrokenAfterSuccess(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("start mock irrd: %v", err)
	}

	t.Cleanup(func() { _ = srv.Close() })
	srv.SetFixture("", "!gas20597", "81.9.0.0/24")

	pool := NewPool(&PoolConfig{
		MaxIdlePerKey: 1,
		MaxTotalConns: 2,
		DialTimeout:   2 * time.Second,
		IOTimeout:     2 * time.Second,
	})

	t.Cleanup(func() { _ = pool.Close() })

	ctx := context.Background()
	if _, warmErr := pool.QueryBatch(ctx, &BatchRequest{
		Backend:  "mock",
		Addr:     srv.Addr(),
		Commands: []string{"!gas20597"},
	}); warmErr != nil {
		t.Fatalf("warm pool: %v", warmErr)
	}

	pool.mu.Lock()
	for _, listSlice := range pool.buckets {
		for _, pc := range listSlice {
			wrapped := &failClearDeadlineConn{Conn: pc.client.conn}
			pc.client.conn = wrapped
			pc.client.pipeline.conn = wrapped
		}
	}

	pool.mu.Unlock()

	res, err := pool.QueryBatch(ctx, &BatchRequest{
		Backend:  "mock",
		Addr:     srv.Addr(),
		Commands: []string{"!gas20597"},
	})

	if err != nil {
		t.Fatalf("QueryBatch returned unexpected err = %v", err)
	}

	if len(res) != 1 || len(res[0].Tokens) != 1 || res[0].Tokens[0] != "81.9.0.0/24" {
		t.Fatalf("responses = %+v, want non-nil valid response even when marked broken post-success", res)
	}
}

func TestClientCloseDoesNotBlockOnInFlightQuery(t *testing.T) {

	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	queryEntered := make(chan struct{})
	srvDone := make(chan struct{})
	go func() {

		defer close(srvDone)
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}

		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		for {
			line, readErr := br.ReadString('\n')
			if readErr != nil {
				return
			}

			switch {
			case line == "!!\n":
				// Persistent-mode banner sends no reply line.

			case strings.HasPrefix(line, "!n"):
				_, _ = io.WriteString(conn, "C\n")

			case strings.HasPrefix(line, "!g"):
				close(queryEntered)
				// Stall until client Close closes the socket.
				_, _ = io.Copy(io.Discard, conn)
				return
			}
		}
	}()

	client := NewClient(listener.Addr().String(), WithDialTimeout(2*time.Second), WithIOTimeout(5*time.Second))
	var group sync.WaitGroup
	queryErrCh := make(chan error, 1)
	group.Go(func() {
		_, qErr := client.QueryBatch(context.Background(), &BatchRequest{Commands: []string{"!gas20597"}})
		queryErrCh <- qErr
	})

	<-queryEntered

	start := time.Now()
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- client.Close()
	}()

	select {
	case closeErr := <-closeDone:
		if closeErr != nil {
			t.Fatalf("Close returned err = %v", closeErr)
		}

		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("Close blocked for %v while QueryBatch held pipeline mutex", elapsed)
		}

	case <-time.After(time.Second):
		t.Fatal("Close deadlocked/blocked behind in-flight QueryBatch")
	}

	if qErr := <-queryErrCh; qErr == nil {
		t.Fatal("expected in-flight QueryBatch to fail after Close")
	}

	group.Wait()
	<-srvDone
}

func TestPipelineSequentialModeStrictlyLimitsInFlightToOne(t *testing.T) {

	t.Parallel()

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})

	pipeline := NewPipeline(clientConn, bufio.NewReader(clientConn), bufio.NewWriter(clientConn), 1, DefaultMaxPayloadBytes, 2*time.Second)

	cmd1Seen := make(chan struct{})
	releaseResp1 := make(chan struct{})
	secondBeforeResp1 := make(chan string, 1)

	srvDone := make(chan struct{})
	go func() {

		defer close(srvDone)
		reader := bufio.NewReader(serverConn)
		line1, err := reader.ReadString('\n')
		if err != nil {
			return
		}

		_ = line1
		close(cmd1Seen)

		// While response 1 has not yet been written, the sequential client MUST NOT write command 2.
		line2Ch := make(chan string, 1)
		go func() {

			l2, rErr := reader.ReadString('\n')
			if rErr == nil {
				line2Ch <- l2
			}
		}()

		select {
		case l2 := <-line2Ch:
			secondBeforeResp1 <- l2
			return

		case <-time.After(40 * time.Millisecond):
		}

		close(releaseResp1)
		tok := "81.9.0.0/24"
		_, _ = fmt.Fprintf(serverConn, "A%d\n%s\nC\n", len(tok)+1, tok)

		l2 := <-line2Ch
		_ = l2
		tok2 := "81.9.1.0/24"
		_, _ = fmt.Fprintf(serverConn, "A%d\n%s\nC\n", len(tok2)+1, tok2)
	}()

	res, err := pipeline.ExecuteWithWindow(context.Background(), []string{"!gas1", "!gas2"}, 1)
	<-srvDone

	select {
	case l2 := <-secondBeforeResp1:
		t.Fatalf("sequential pipeline (window=1) sent second command %q before receiving first response", l2)

	default:
	}

	if err != nil {
		t.Fatalf("ExecuteWithWindow: %v", err)
	}

	if len(res) != 2 {
		t.Fatalf("len(res) = %d, want 2", len(res))
	}
}

func TestMiddlewareQuerierPoliteExemptsClientErrorsAndReleasesHalfOpen(t *testing.T) {

	t.Parallel()

	clientErrors := []error{
		ErrInvalidSource,
		ErrInvalidCommand,
		ErrNoData,
		ErrKeyNotFound,
		ErrPayloadTooLarge,
	}

	for _, cErr := range clientErrors {
		var tripped atomic.Int32
		query := QuerierMiddlewarePolite(PoliteConfig{
			FailureThreshold: 2,
			OpenDuration:     time.Minute,
			MaxConcurrent:    4,
			OnCircuitState: func(_ context.Context, _ string, state CircuitState) {
				if state == CircuitOpen {
					tripped.Add(1)
				}
			},
		})(QuerierFunc(func(_ context.Context, _ *BatchRequest) ([]Response, error) {
			return nil, cErr
		}))

		for range 4 {
			_, err := query.QueryBatch(context.Background(), &BatchRequest{Backend: "ntt", Commands: []string{"!gas1"}})
			if !errors.Is(err, cErr) {
				t.Fatalf("err = %v, want %v", err, cErr)
			}
		}

		if tripped.Load() != 0 {
			t.Fatalf("circuit opened on client error %v", cErr)
		}
	}

	// Verify a half-open probe hitting ErrPayloadTooLarge releases cleanly so the next probe can recover.
	var callNum atomic.Int32
	request := QuerierMiddlewarePolite(PoliteConfig{
		FailureThreshold: 1,
		OpenDuration:     20 * time.Millisecond,
		MaxConcurrent:    4,
	})(QuerierFunc(func(_ context.Context, _ *BatchRequest) ([]Response, error) {

		switch callNum.Add(1) {
		case 1:
			return nil, errors.New("transient tcp reset")

		case 2:
			return nil, ErrPayloadTooLarge

		default:
			return []Response{{Code: 'C'}}, nil
		}
	}))

	if _, err := request.QueryBatch(context.Background(), &BatchRequest{Backend: "ntt", Commands: []string{"!gas1"}}); err == nil {
		t.Fatal("expected initial failure")
	}

	time.Sleep(30 * time.Millisecond)

	if _, err := request.QueryBatch(context.Background(), &BatchRequest{Backend: "ntt", Commands: []string{"!gas1"}}); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("probe err = %v, want ErrPayloadTooLarge", err)
	}

	if res, err := request.QueryBatch(context.Background(), &BatchRequest{Backend: "ntt", Commands: []string{"!gas1"}}); err != nil || len(res) != 1 {
		t.Fatalf("immediate follow-up probe after half-open client error release failed: res=%v err=%v", res, err)
	}
}
