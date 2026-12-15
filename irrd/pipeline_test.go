package irrd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func TestPipelineEquivalenceWithSequentialAndChunkedReads(t *testing.T) {

	t.Parallel()

	srv, err := irrdtest.NewServer()
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	defer func() { _ = srv.Close() }()

	const total = 120
	commands := make([]string, 0, total+3)
	for i := 1; i <= total; i++ {
		cmd := fmt.Sprintf("!gas%d", i)
		commands = append(commands, cmd)
		switch i % 4 {
		case 0:
			srv.SetFixture("", cmd) // empty -> C

		case 1:
			srv.SetFixture("", cmd, fmt.Sprintf("10.%d.0.0/24", i), fmt.Sprintf("10.%d.1.0/24", i))

		case 2:

			// omit -> D

		default:
			srv.SetFixture("", cmd, fmt.Sprintf("198.51.%d.0/24", i))
		}
	}

	commands = append(commands, "!gas5000", "!gas5001")
	srv.SetFaults(irrdtest.FaultConfig{
		ChunkSize:   1, // 1-byte TCP splits across every header, payload, and trailer!
		ExtraSpaces: true,
		ErrorReplies: map[string]string{
			"!gas5000": "E multiple keys found",
			"!gas5001": "F internal query error",
		},
	})

	pipedClient, err := Dial(context.Background(), srv.Addr(), WithPipelineWindow(8))
	if err != nil {
		t.Fatalf("Dial piped: %v", err)
	}

	defer func() { _ = pipedClient.Close() }()

	seqClient, err := Dial(context.Background(), srv.Addr(), WithSequential(true))
	if err != nil {
		t.Fatalf("Dial seq: %v", err)
	}

	defer func() { _ = seqClient.Close() }()

	pipedRes, err := pipedClient.QueryBatch(context.Background(), &BatchRequest{Commands: commands})
	if err != nil {
		t.Fatalf("piped QueryBatch: %v", err)
	}

	seqRes, err := seqClient.QueryBatch(context.Background(), &BatchRequest{Commands: commands})
	if err != nil {
		t.Fatalf("seq QueryBatch: %v", err)
	}

	if len(pipedRes) != len(commands) || len(seqRes) != len(commands) {
		t.Fatalf("len mismatch: piped=%d seq=%d want=%d", len(pipedRes), len(seqRes), len(commands))
	}

	for i := range commands {
		if pipedRes[i].Code != seqRes[i].Code ||
			pipedRes[i].Message != seqRes[i].Message ||
			!slices.Equal(pipedRes[i].Tokens, seqRes[i].Tokens) {
			t.Fatalf("mismatch at %d (%s): piped=%+v seq=%+v", i, commands[i], pipedRes[i], seqRes[i])
		}
	}

	if pipedRes[len(pipedRes)-2].Code != 'E' || pipedRes[len(pipedRes)-1].Code != 'F' {
		t.Fatalf("expected E and F at tail, got %+v and %+v", pipedRes[len(pipedRes)-2], pipedRes[len(pipedRes)-1])
	}
}

func TestPipelineFaultsPayloadCapDisconnectAndCancel(t *testing.T) {

	t.Parallel()

	t.Run("payload_too_large", func(t *testing.T) {

		t.Parallel()
		srv, err := irrdtest.NewServer()
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = srv.Close() }()

		srv.SetFixture("", "!gas1", "10.0.0.0/24")
		srv.SetFaults(irrdtest.FaultConfig{
			InjectMalformedA: "A999999999999\n",
		})

		char, err := Dial(context.Background(), srv.Addr(), WithMaxPayloadBytes(1024))
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = char.Close() }()

		_, err = char.QueryBatch(context.Background(), &BatchRequest{Commands: []string{"!gas1"}})
		if !errors.Is(err, ErrPayloadTooLarge) {
			t.Fatalf("err = %v, want ErrPayloadTooLarge", err)
		}

		if !char.Broken() {
			t.Fatal("client should be marked broken after ErrPayloadTooLarge")
		}

		// A direct client must redial even if the source selection is unchanged.
		srv.SetFaults(irrdtest.FaultConfig{})
		replies, retryErr := char.QueryBatch(t.Context(), &BatchRequest{Commands: []string{"!gas1"}})
		if retryErr != nil || len(replies) != 1 || !slices.Equal(replies[0].Tokens, []string{"10.0.0.0/24"}) || char.Broken() {
			t.Fatalf("recovery: %v, %v", replies, retryErr)
		}

	})

	t.Run("drop_mid_payload", func(t *testing.T) {

		t.Parallel()
		srv, err := irrdtest.NewServer()
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = srv.Close() }()

		srv.SetFixture("", "!gas1", "10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24")
		srv.SetFaults(irrdtest.FaultConfig{DropMidPayload: true})

		chVal, err := Dial(context.Background(), srv.Addr())
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = chVal.Close() }()

		if _, err = chVal.QueryBatch(context.Background(), &BatchRequest{Commands: []string{"!gas1"}}); err == nil {
			t.Fatal("expected error on mid-payload drop")
		}

		if !chVal.Broken() {
			t.Fatal("client must be broken after mid-payload EOF")
		}
	})

	t.Run("context_timeout", func(t *testing.T) {

		t.Parallel()
		srv, err := irrdtest.NewServer()
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = srv.Close() }()

		srv.SetFixture("", "!gas1", "10.0.0.0/24")
		srv.SetFaults(irrdtest.FaultConfig{PipelineDelay: 250 * time.Millisecond})

		client, err := Dial(context.Background(), srv.Addr())
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = client.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()

		_, err = client.QueryBatch(ctx, &BatchRequest{Commands: []string{"!gas1"}})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}

		if !client.Broken() {
			t.Fatal("client must be broken after mid-query timeout")
		}
	})
}

func TestReadResponseEdgeCases(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name    string
		wire    string
		wantErr error
		wantCd  byte
	}{
		{"zero_length_A", "A0\nC\n", nil, 'A'},
		{"whitespace_only_A", "A3\n   C\n", nil, 'A'},
		{"trailing_F_after_A", "A4\nabc\nF failed\n", nil, 'F'},
		{"empty_line", "\n", ErrMalformedReply, 0},
		{"unknown_code", "X123\n", ErrMalformedReply, 0},
		{"missing_A_len", "A\n", ErrMalformedReply, 0},
		{"negative_A_len", "A-5\n", ErrMalformedReply, 0},
		{"above_int32_A_len", "A2147483648\n", ErrPayloadTooLarge, 0},
		{"max_int64_A_len", "A9223372036854775807\n", ErrPayloadTooLarge, 0},
		{"above_int64_A_len", "A9223372036854775808\n", ErrMalformedReply, 0},
		{"overflow_A_len", "A99999999999999999999999999\n", ErrMalformedReply, 0},
		{"bad_trailer_empty", "A2\nx\n\n", ErrMalformedReply, 0},
		{"bad_trailer_code", "A2\nx\nZ\n", ErrMalformedReply, 0},
		{"header_line_too_long", strings.Repeat("Z", maxHeaderLineBytes+10) + "\n", ErrMalformedReply, 0},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()
			br := bufio.NewReader(strings.NewReader(test.wire))
			resp, err := readResponse(br, 1024)
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("readResponse err = %v, want %v", err, test.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("readResponse unexpected err = %v", err)
			}

			if resp.Code != test.wantCd {
				t.Fatalf("Code = %c, want %c", resp.Code, test.wantCd)
			}
		})
	}
}

func TestPipelineDirectExecuteAndWriteError(t *testing.T) {

	t.Parallel()

	// Exercise NewPipeline defaults (nil bufio, zero window/maxPayload/timeout) and Execute().
	c1, secondClient := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = secondClient.Close() }()

	pipeline := NewPipeline(c1, nil, nil, 0, 0, 0)
	if res, err := pipeline.Execute(context.Background(), nil); err != nil || res != nil {
		t.Fatalf("empty Execute = (%v, %v)", res, err)
	}

	// Pre-canceled context fails immediately without writing.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := pipeline.Execute(canceledCtx, []string{"!gas1"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Execute err = %v, want context.Canceled", err)
	}

	// Normal round-trip through net.Pipe.
	go func() {

		br := bufio.NewReader(secondClient)
		line, _ := br.ReadString('\n')
		if strings.TrimSpace(line) == "!gas1" {
			_, _ = secondClient.Write([]byte("A12\n10.0.0.0/24\nC\n"))
		}
	}()

	res, err := pipeline.Execute(context.Background(), []string{"!gas1"})
	if err != nil || len(res) != 1 || !slices.Equal(res[0].Tokens, []string{"10.0.0.0/24"}) {
		t.Fatalf("Pipe Execute = (%+v, %v)", res, err)
	}

	// Closing peer before writing exercises writeLoop error & Broken().
	_ = secondClient.Close()
	if _, err = pipeline.Execute(context.Background(), []string{"!gas1"}); err == nil {
		t.Fatal("expected error writing to closed peer")
	}

	if !pipeline.Broken() {
		t.Fatal("pipeline should be broken after peer close")
	}
}
