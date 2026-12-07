package irrd

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestNormalizeAddr(t *testing.T) {

	t.Parallel()

	valid := []struct {
		in   string
		want string
	}{
		{"whois.radb.net", "whois.radb.net:43"},
		{"whois.radb.net:4343", "whois.radb.net:4343"},
		{"127.0.0.1", "127.0.0.1:43"},
		{"127.0.0.1:4300", "127.0.0.1:4300"},
		{"::1", "[::1]:43"},
		{"[::1]", "[::1]:43"},
		{"[::1]:4343", "[::1]:4343"},
		{"2001:db8::1", "[2001:db8::1]:43"},
		{"  rr.ntt.net  ", "rr.ntt.net:43"},
	}

	for _, test := range valid {
		got, err := NormalizeAddr(test.in)
		if err != nil {
			t.Fatalf("NormalizeAddr(%q) error = %v", test.in, err)
		}

		if got != test.want {
			t.Fatalf("NormalizeAddr(%q) = %q, want %q", test.in, got, test.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		":43",
		"host:",
		"[not-an-ip]",
		"fe80::1%eth0",
		"bad:host:port",
	}

	for _, in := range invalid {
		if got, err := NormalizeAddr(in); err == nil {
			t.Fatalf("NormalizeAddr(%q) = %q, want error", in, got)
		}
	}
}

func TestCanonicalSources(t *testing.T) {

	t.Parallel()

	got, err := CanonicalSources([]string{"ripe, apnic", "RADB", ""})
	if err != nil {
		t.Fatalf("CanonicalSources error = %v", err)
	}

	if got != "RIPE,APNIC,RADB" {
		t.Fatalf("CanonicalSources = %q, want RIPE,APNIC,RADB", got)
	}

	empty, err := CanonicalSources(nil)
	if err != nil || empty != "" {
		t.Fatalf("CanonicalSources(nil) = (%q, %v)", empty, err)
	}

	for _, bad := range [][]string{
		{"RIPE\n!q"},
		{"RIPE\rRADB"},
		{"RIPE RADB"},
		{"RIPE\x00"},
	} {
		if _, badErr := CanonicalSources(bad); !errors.Is(badErr, ErrInvalidSource) {
			t.Fatalf("CanonicalSources(%q) err = %v, want ErrInvalidSource", bad, badErr)
		}
	}
}

func TestClientHandshakeLazyDialAndClose(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	defer func() { _ = srv.Close() }()

	srv.SetFixture("RIPE", "!iAS-ELTEL,1", "AS20597", "AS34102")
	srv.SetFixture("RIPE", "!gas20597", "81.9.0.0/20")

	// Lazy client must not dial on empty command batches.
	lazy := NewClient(
		srv.Addr(),
		WithSources("ripe", "radb"),
		WithIdentify("bgpsieve-test/1.0"),
		WithLocalAddr("127.0.0.1"),
		WithDialTimeout(5*time.Second),
		WithIOTimeout(5*time.Second),
	)
	defer func() { _ = lazy.Close() }()

	if lazy.Broken() {
		t.Fatal("fresh client must not be broken")
	}

	if !lazy.CreatedAt().IsZero() {
		t.Fatal("undialed client must have zero CreatedAt")
	}

	res, err := lazy.QueryBatch(context.Background(), &BatchRequest{Commands: nil})
	if err != nil || len(res) != 0 {
		t.Fatalf("empty QueryBatch = (%v, %v), want nil, nil", res, err)
	}

	if srv.ConnectionCount() != 0 {
		t.Fatalf("ConnectionCount() = %d after empty batch, want 0", srv.ConnectionCount())
	}

	// First real batch triggers dial + !! + !s + !n handshake.
	res, err = lazy.QueryBatch(context.Background(), &BatchRequest{
		Commands: []string{"!iAS-ELTEL,1", "!gas20597", "!gas999999"},
	})

	if err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}

	if len(res) != 3 {
		t.Fatalf("len(res) = %d, want 3", len(res))
	}

	if res[0].Code != 'A' || !slices.Equal(res[0].Tokens, []string{"AS20597", "AS34102"}) {
		t.Fatalf("res[0] = %+v", res[0])
	}

	if res[1].Code != 'A' || !slices.Equal(res[1].Tokens, []string{"81.9.0.0/20"}) {
		t.Fatalf("res[1] = %+v", res[1])
	}

	if res[2].Code != 'D' || !errors.Is(res[2].Err("!gas999999"), ErrKeyNotFound) {
		t.Fatalf("res[2] = %+v", res[2])
	}

	if err = lazy.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Second Close is a no-op.
	if err = lazy.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Querying a closed client fails cleanly.
	if _, err = lazy.QueryBatch(context.Background(), &BatchRequest{Commands: []string{"!gas20597"}}); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("closed QueryBatch err = %v, want ErrPoolClosed", err)
	}

	// Wait briefly for server to finish recording !q.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if slices.Contains(srv.RecordedQueries(), "!q") {
			break
		}

		time.Sleep(5 * time.Millisecond)
	}

	gotQueries := srv.RecordedQueries()
	wantPrefix := []string{"!!", "!sRIPE,RADB", "!nbgpsieve-test/1.0", "!iAS-ELTEL,1", "!gas20597", "!gas999999", "!q"}
	if !slices.Equal(gotQueries, wantPrefix) {
		t.Fatalf("RecordedQueries = %v, want %v", gotQueries, wantPrefix)
	}
}

func TestClientHandshakeErrorsAndValidation(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	defer func() { _ = srv.Close() }()

	srv.SetFaults(irrdtest.FaultConfig{
		RejectSources: map[string]string{
			"BOGUS": "source(s) unavailable",
		},
	})

	_, err = Dial(context.Background(), srv.Addr(), WithSources("bogus"))
	if !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("Dial invalid source err = %v, want ErrInvalidSource", err)
	}

	var protoErr *ErrorProtocol
	if !errors.As(err, &protoErr) || protoErr.Code != 'F' {
		t.Fatalf("expected ErrorProtocol with code F, got %v", err)
	}

	if protoErr.Error() == "" || (&ErrorProtocol{Code: 'E', Message: "dup"}).Error() == "" {
		t.Fatal("ErrorProtocol.Error() should be non-empty")
	}

	// Invalid identify string with CR/LF rejected before dialing.
	if _, err = Dial(context.Background(), srv.Addr(), WithIdentify("bad\nagent")); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("invalid identify err = %v, want ErrInvalidCommand", err)
	}

	// Invalid local bind address rejected.
	if _, err = Dial(context.Background(), srv.Addr(), WithLocalAddr("not-an-ip")); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("invalid local addr err = %v, want ErrInvalidCommand", err)
	}

	// Disabling identify skips !n.
	srv.ResetRecordedQueries()
	srv.SetFaults(irrdtest.FaultConfig{})
	c, err := Dial(context.Background(), srv.Addr(), WithIdentify(""))
	if err != nil {
		t.Fatalf("Dial no-identify: %v", err)
	}

	_ = c.Close()

	// Command injection rejected before hitting the wire.
	secondClient, err := Dial(context.Background(), srv.Addr())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}

	defer func() { _ = secondClient.Close() }()

	for _, badCmd := range []string{"", "!gas1\n!q", "!gas1\r", "!gas1\x00"} {
		if _, cmdErr := secondClient.QueryBatch(context.Background(), &BatchRequest{Commands: []string{badCmd}}); !errors.Is(cmdErr, ErrInvalidCommand) {
			t.Fatalf("QueryBatch(%q) err = %v, want ErrInvalidCommand", badCmd, cmdErr)
		}
	}
}

func TestResponseErr(t *testing.T) {

	t.Parallel()

	if err := (Response{Code: 'A'}).Err("!gas1"); err != nil {
		t.Fatalf("A err = %v", err)
	}

	if !errors.Is((Response{Code: 'C'}).Err("!gas1"), ErrNoData) {
		t.Fatal("C should return ErrNoData")
	}

	if !errors.Is((Response{Code: 'D'}).Err("!gas1"), ErrKeyNotFound) {
		t.Fatal("D should return ErrKeyNotFound")
	}

	var pe *ErrorProtocol
	if !errors.As((Response{Code: 'E', Message: "multiple"}).Err("!gas1"), &pe) || pe.Code != 'E' {
		t.Fatal("E should return ErrorProtocol")
	}

	if !errors.As((Response{Code: 'F', Message: "failed"}).Err("!gas1"), &pe) || pe.Code != 'F' {
		t.Fatal("F should return ErrorProtocol")
	}

	if !errors.Is((Response{Code: 'Z'}).Err("!gas1"), ErrMalformedReply) {
		t.Fatal("Z should return ErrMalformedReply")
	}
}

func TestClientDialErrorsAndReqSources(t *testing.T) {

	t.Parallel()

	// Invalid server address fails NormalizeAddr.
	if _, err := Dial(context.Background(), ""); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("empty addr err = %v, want ErrInvalidCommand", err)
	}

	// Invalid sources on Dial.
	if _, err := Dial(context.Background(), "127.0.0.1:43", WithSources("RIPE\nBAD")); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("invalid source err = %v, want ErrInvalidSource", err)
	}

	// Unreachable port returns dial error.
	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatal(err)
	}

	closedAddr := srv.Addr()
	_ = srv.Close()

	if _, err = Dial(context.Background(), closedAddr, WithDialTimeout(200*time.Millisecond)); err == nil {
		t.Fatal("expected dial error on closed listener")
	}

	// Lazy client honors req.Sources when client had no default sources.
	srv2, err := irrdtest.NewServer()
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = srv2.Close() }()

	srv2.SetFixture("APNIC", "!gas1", "203.0.113.0/24")
	lazy := NewClient(srv2.Addr())
	defer func() { _ = lazy.Close() }()

	res, err := lazy.QueryBatch(context.Background(), &BatchRequest{
		Sources:  []string{"APNIC"},
		Commands: []string{"!gas1"},
	})

	if err != nil || !slices.Equal(res[0].Tokens, []string{"203.0.113.0/24"}) {
		t.Fatalf("lazy req.Sources = (%+v, %v)", res, err)
	}

	if firstByteOrZero("") != 0 || firstByteOrZero("F") != 'F' {
		t.Fatal("firstByteOrZero mismatch")
	}

	// Server closing immediately mid-handshake causes Dial error (exercises handshake EOF).
	var lc net.ListenConfig
	listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = listener.Close() }()

	go func() {

		for {
			conn, aErr := listener.Accept()
			if aErr != nil {
				return
			}

			_ = conn.Close()
		}
	}()

	if _, err = Dial(context.Background(), listener.Addr().String(), WithSources("RIPE")); err == nil {
		t.Fatal("expected handshake EOF error for sources")
	}

	if _, err = Dial(context.Background(), listener.Addr().String()); err == nil {
		t.Fatal("expected handshake EOF error for identify")
	}
}
