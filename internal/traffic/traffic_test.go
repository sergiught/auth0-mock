package traffic_test

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/traffic"
)

func seqs(entries []traffic.Entry) []uint64 {
	out := make([]uint64, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Seq)
	}

	return out
}

func addN(l *traffic.Log, n int) {
	for range n {
		l.Add(traffic.Entry{Method: "GET", Path: "/x"})
	}
}

func TestLog_AddAssignsIncreasingSeq(t *testing.T) {
	l := traffic.New(10)
	addN(l, 3)

	assert.Equal(t, []uint64{1, 2, 3}, seqs(l.List(0, 0)))
}

func TestLog_AddReturnsStoredEntry(t *testing.T) {
	l := traffic.New(10)
	got := l.Add(traffic.Entry{Path: "/x"})

	assert.Equal(t, uint64(1), got.Seq)
	assert.Equal(t, "/x", got.Path)
}

func TestLog_WrapsAtSize(t *testing.T) {
	l := traffic.New(2)
	addN(l, 3)

	assert.Equal(t, []uint64{2, 3}, seqs(l.List(0, 0)))
}

func TestLog_ListSinceAndLimit(t *testing.T) {
	l := traffic.New(10)
	addN(l, 5)

	assert.Equal(t, []uint64{4, 5}, seqs(l.List(3, 0)))
	assert.Equal(t, []uint64{4, 5}, seqs(l.List(0, 2)))
	assert.Equal(t, []uint64{2, 3, 4, 5}, seqs(l.List(1, 10)))
}

func TestLog_ClearKeepsSeq(t *testing.T) {
	l := traffic.New(10)
	addN(l, 2)
	l.Clear()
	addN(l, 1)

	assert.Equal(t, []uint64{3}, seqs(l.List(0, 0)))
}

func TestLog_ZeroSizeRecordsNothing(t *testing.T) {
	l := traffic.New(0)
	e := traffic.Entry{Path: "/x"}

	assert.Equal(t, e, l.Add(e))
	assert.Empty(t, l.List(0, 0))
	assert.Equal(t, 0, l.Size())
}

func TestLog_NegativeSizeIsZero(t *testing.T) {
	assert.Equal(t, 0, traffic.New(-3).Size())
}

func TestLog_SubscribeReceivesNewEntries(t *testing.T) {
	l := traffic.New(10)
	ch, cancel := l.Subscribe()

	l.Add(traffic.Entry{})

	select {
	case e := <-ch:
		assert.Equal(t, uint64(1), e.Seq)
	case <-time.After(time.Second):
		t.Fatal("no entry received")
	}

	cancel()
	cancel() // Idempotent.
	assert.NotPanics(t, func() { l.Add(traffic.Entry{}) })
}

func TestLog_SlowSubscriberIsDroppedNotBlocking(t *testing.T) {
	l := traffic.New(10)
	ch, cancel := l.Subscribe()

	done := make(chan struct{})
	go func() {
		addN(l, 200)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Add blocked on a slow subscriber")
	}

	closed := false
	for range 300 {
		if _, ok := <-ch; !ok {
			closed = true

			break
		}
	}

	require.True(t, closed, "slow subscriber channel should be closed")
	assert.NotPanics(t, cancel, "cancel after the log dropped the subscriber")
}

func TestLog_ConcurrentAddAndList(t *testing.T) {
	const size = 500

	l := traffic.New(size)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for range 100 {
				l.Add(traffic.Entry{})
				l.List(0, 10)
			}
		}()
	}

	wg.Wait()

	assert.Len(t, l.List(0, 0), min(size, 800))
}

func TestLog_CloseIsIdempotent(t *testing.T) {
	l := traffic.New(1)
	select {
	case <-l.Done():
		t.Fatal("Done must be open before Close")
	default:
	}

	l.Close()
	l.Close()

	select {
	case <-l.Done():
	default:
		t.Fatal("Done must be closed after Close")
	}
}
