package irrd

import (
	"context"
	"fmt"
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

	// Simulate modest loopback/WAN processing jitter.
	srv.SetFaults(irrdtest.FaultConfig{PipelineDelay: 200 * time.Microsecond})

	b.Run("Pipelined_Window64", func(b *testing.B) {

		char, dialErr := Dial(context.Background(), srv.Addr(), WithPipelineWindow(64))
		if dialErr != nil {
			b.Fatal(dialErr)
		}

		defer func() { _ = char.Close() }()

		b.ReportAllocs()
		for b.Loop() {
			if _, qErr := char.QueryBatch(context.Background(), &BatchRequest{Commands: commands}); qErr != nil {
				b.Fatal(qErr)
			}
		}
	})

	b.Run("Sequential_Window1", func(b *testing.B) {

		chVal, dialErr := Dial(context.Background(), srv.Addr(), WithSequential(true))
		if dialErr != nil {
			b.Fatal(dialErr)
		}

		defer func() { _ = chVal.Close() }()

		b.ReportAllocs()
		for b.Loop() {
			if _, qErr := chVal.QueryBatch(context.Background(), &BatchRequest{Commands: commands}); qErr != nil {
				b.Fatal(qErr)
			}
		}
	})
}
