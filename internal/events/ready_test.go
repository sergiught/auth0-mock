package events

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tmaxmax/go-sse"
)

// panicOnceReplayer panics on the first Put or Replay call it sees
// (whichever is selected), then behaves as a no-op replayer.
type panicOnceReplayer struct {
	onPut  bool
	fired  atomic.Bool
	puts   atomic.Int32
	replay atomic.Int32
}

func (p *panicOnceReplayer) Put(msg *sse.Message, _ []string) (*sse.Message, error) {
	p.puts.Add(1)
	if p.onPut && p.fired.CompareAndSwap(false, true) {
		panic("inner Put blew up")
	}
	return msg, nil
}

func (p *panicOnceReplayer) Replay(sse.Subscription) error {
	p.replay.Add(1)
	if !p.onPut && p.fired.CompareAndSwap(false, true) {
		panic("inner Replay blew up")
	}
	return nil
}

// go-sse answers a panic from a Replayer by setting Joe's replayer to
// nil, after which Joe never calls Replay again. If readyReplayer let
// the inner panic through, every later subscriber would be registered
// but never get its :connected frame.
func TestReadyReplayer_InnerPanicKeepsConnectedFrameForLaterSubscribers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		onPut bool
	}{
		{"panic in Replay", false},
		{"panic in Put", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := &panicOnceReplayer{onPut: tc.onPut}
			joe := &sse.Joe{Replayer: &readyReplayer{inner: inner}}
			srv := &sse.Server{
				Provider: readyProvider{Joe: joe},
				OnSession: func(_ http.ResponseWriter, _ *http.Request) ([]string, bool) {
					return []string{"t"}, true
				},
			}
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r = r.WithContext(withOnReady(r.Context(), func() {
					_, _ = w.Write([]byte(":connected\n\n"))
					w.(http.Flusher).Flush()
				}))
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				srv.ServeHTTP(w, r)
			}))
			// Cleanups run LIFO: close the server (waiting out every handler)
			// while Joe is still alive, then shut Joe down.
			t.Cleanup(func() { _ = joe.Shutdown(context.Background()) })
			t.Cleanup(ts.Close)

			if tc.onPut {
				// Trip the panic before anyone subscribes.
				m := &sse.Message{}
				m.AppendData("warmup")
				require.NoError(t, joe.Publish(m, []string{"t"}))
			}

			var readers []*bufio.Reader
			for i := range 3 {
				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
				require.NoError(t, err)
				resp, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				t.Cleanup(func() { _ = resp.Body.Close() })
				r := bufio.NewReader(resp.Body)
				readLineWithin(t, r, ":connected", i)
				readers = append(readers, r)
			}

			m := &sse.Message{}
			m.AppendData("after-panic")
			require.NoError(t, joe.Publish(m, []string{"t"}))
			for i, r := range readers {
				readLineWithin(t, r, "data: after-panic", i)
			}
			assert.True(t, inner.fired.Load(), "the inner replayer must have panicked")
		})
	}
}

// readLineWithin reads lines until one equals want, failing after 2s.
func readLineWithin(t *testing.T, r *bufio.Reader, want string, sub int) {
	t.Helper()
	done := make(chan bool, 1)
	go func() {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				done <- false
				return
			}
			if strings.TrimSpace(line) == want {
				done <- true
				return
			}
		}
	}()
	select {
	case ok := <-done:
		require.True(t, ok, "subscriber %d: stream ended before %q", sub, want)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "timed out", "subscriber %d never saw %q", sub, want)
	}
}
