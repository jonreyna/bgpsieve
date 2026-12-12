package irrd

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
)

const (
	// ChunkSize bounds the replies retained by registry consumers.
	ChunkSize      = 1000
	maxCommands    = 100000
	maxBytes       = 64 << 20
	maxTokens      = 1000000
	maxReplyTokens = 250000
	maxRoutes      = 250000
)

// WithWorkBudget shares request ceilings through expansion and validation.
// Nested calls reuse the same counters. Start with the parent context for a new request.
func WithWorkBudget(ctx context.Context) context.Context {
	if _, ok := ctx.Value(budgetKey{}).(*workBudget); ok {
		return ctx
	}

	return context.WithValue(ctx, budgetKey{}, new(workBudget))
}

type workBudget struct {
	commands, bytes, tokens, routes, requested atomic.Int64
}

func budgetFor(ctx context.Context) *workBudget {
	if budget, ok := ctx.Value(budgetKey{}).(*workBudget); ok {
		return budget
	}

	return new(workBudget)
}

func charge(counter *atomic.Int64, count, limit int, kind string) error {
	if counter.Add(int64(count)) > int64(limit) {
		return fmt.Errorf("%w: request exceeded %d %s", ErrPayloadTooLarge, limit, kind)
	}

	return nil
}

// ChargeRoutes accounts for input routes, including range expansions and validator records.
func ChargeRoutes(ctx context.Context, count int) error {
	if count < 0 {
		return ErrInvalidCommand
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	return charge(&budgetFor(ctx).routes, count, maxRoutes, "routes")
}

// QueryChunks delivers replies in order and stops on the first error.
// The callback receives the original command index. Discard all output on error.
func QueryChunks(ctx context.Context, querier Querier, request *BatchRequest, visit func(int, Response) error) error {

	ctx = WithWorkBudget(ctx)
	if err := charge(&budgetFor(ctx).requested, len(request.Commands), maxCommands, "requested commands"); err != nil {
		return err
	}

	offset := 0
	for commands := range slices.Chunk(request.Commands, ChunkSize) {
		if err := ctx.Err(); err != nil {
			return err
		}

		chunk := *request
		chunk.Commands = commands
		replies, err := querier.QueryBatch(ctx, &chunk)
		if err != nil {
			return err
		}

		if len(replies) != len(commands) {
			return fmt.Errorf("%w: %d replies for %d commands", ErrMalformedReply, len(replies), len(commands))
		}

		for i, reply := range replies {
			if err := ctx.Err(); err != nil {
				return err
			}

			if err := visit(offset+i, reply); err != nil {
				return err
			}
		}

		offset += len(commands)
	}

	return ctx.Err()
}
