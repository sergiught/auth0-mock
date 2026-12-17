package events

import (
	"context"

	"github.com/tmaxmax/go-sse"
)

// The :connected frame doubles as the readiness signal clients wait on
// before publishing, so it must not reach the wire until the subscriber
// is registered with go-sse's Joe. Joe replays on its own goroutine
// immediately before adding the subscriber to its map, with no yield in
// between, so anything Joe publishes after Replay returns reaches the
// subscriber. The types below hook that moment: the provider tags each
// subscription's client, and the replayer fires the per-request callback
// just before delegating to the real replayer, which keeps the frame
// ahead of any replayed events.

// readyKey carries the per-request onReady callback in the context.
type readyKey struct{}

// withOnReady returns a context carrying f, to be called once the
// subscription is about to be registered.
func withOnReady(ctx context.Context, f func()) context.Context {
	return context.WithValue(ctx, readyKey{}, f)
}

// readyProvider wraps Joe so every subscription's client carries the
// request's onReady callback.
type readyProvider struct{ *sse.Joe }

// Subscribe tags sub.Client with the callback found in ctx, if any.
func (p readyProvider) Subscribe(ctx context.Context, sub sse.Subscription) error {
	if f, ok := ctx.Value(readyKey{}).(func()); ok {
		sub.Client = &readyClient{MessageWriter: sub.Client, onReady: f}
	}
	return p.Joe.Subscribe(ctx, sub)
}

// readyClient is a MessageWriter that remembers the callback to fire at
// registration time.
type readyClient struct {
	sse.MessageWriter
	onReady func()
}

// readyReplayer fires onReady for tagged subscriptions, then delegates
// to inner. A nil inner behaves like go-sse's no-op replayer.
type readyReplayer struct{ inner sse.Replayer }

func (r readyReplayer) Put(msg *sse.Message, topics []string) (*sse.Message, error) {
	if r.inner == nil {
		return msg, nil
	}
	return r.inner.Put(msg, topics)
}

func (r readyReplayer) Replay(sub sse.Subscription) error {
	if c, ok := sub.Client.(*readyClient); ok {
		c.onReady()
	}
	if r.inner == nil {
		return nil
	}
	return r.inner.Replay(sub)
}
