package irrd

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/jonreyna/bgpsieve/irrd/irrdtest"
)

func BenchmarkIRRdPipelineVsSequential(b *testing.B) {

	srv, err := irrdtest.NewServer()
	if err != nil {
		b.Fatalf("NewServer: %v", err)
	}

	defer func() { _ = srv.Close() }()

	const batchSize = 50
	commands := make([]string, batchSize)
	for i := range batchSize {
		cmd := fmt.Sprintf("!gas%d", i+1)
		commands[i] = cmd
		srv.SetFixture("", cmd, fmt.Sprintf("10.%d.0.0/24", i))
	}

	for _, delay := range []time.Duration{0, 2 * time.Millisecond} {
		for _, window := range []int{1, 64} {
			name := fmt.Sprintf("WriteDelay_%s/Window%d", delay, window)
			b.Run(name, func(b *testing.B) {
				client, dialErr := Dial(b.Context(), srv.Addr())
				if dialErr != nil {
					b.Fatal(dialErr)
				}
				defer func() { _ = client.Close() }()
				// Apply a fixed transport delay to each flush, never to individual
				// command handling on the fixture server.
				if delay > 0 {
					client.pipeline.bw.Reset(delayedWriter{client.conn, delay})
				}
				b.ReportAllocs()
				for b.Loop() {
					if _, queryErr := client.pipeline.ExecuteWithWindow(context.Background(), commands, window); queryErr != nil {
						b.Fatal(queryErr)
					}
				}
			})
		}
	}
}

type delayedWriter struct {
	conn  net.Conn
	delay time.Duration
}

func (writer delayedWriter) Write(payload []byte) (int, error) {
	time.Sleep(writer.delay)
	return writer.conn.Write(payload)
}
