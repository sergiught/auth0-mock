package events

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tmaxmax/go-sse"
)

type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	d.deadline = t
	return nil
}

func TestDrainableWriter_PassesThroughUntilDrained(t *testing.T) {
	rec := httptest.NewRecorder()
	d := &drainableWriter{ResponseWriter: rec}

	n, err := d.Write([]byte("live"))
	require.NoError(t, err)
	assert.Equal(t, 4, n)
	d.Flush()
	assert.True(t, rec.Flushed)
	assert.Equal(t, "live", rec.Body.String())

	rec.Flushed = false
	d.markDrained()

	n, err = d.Write([]byte("late"))
	require.NoError(t, err)
	assert.Equal(t, 4, n, "drained writes report success")
	d.Flush()
	assert.False(t, rec.Flushed, "drained flush is suppressed")
	assert.Equal(t, "live", rec.Body.String(), "drained writes never reach the client")
}

func TestDrainableWriter_FlushWithoutFlusherIsNoop(t *testing.T) {
	d := &drainableWriter{ResponseWriter: struct{ http.ResponseWriter }{httptest.NewRecorder()}}
	assert.NotPanics(t, d.Flush)
}

func TestDrainableWriter_UnwrapReachesUnderlyingWriter(t *testing.T) {
	dw := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	d := &drainableWriter{ResponseWriter: dw}
	assert.Same(t, dw, d.Unwrap())

	want := time.Unix(1700000002, 0)
	require.NoError(t, http.NewResponseController(d).SetWriteDeadline(want))
	assert.Equal(t, want, dw.deadline)
}

func TestFlattenShutdownErr(t *testing.T) {
	other := errors.New("boom")
	assert.NoError(t, flattenShutdownErr(nil))
	assert.NoError(t, flattenShutdownErr(context.Canceled))
	assert.NoError(t, flattenShutdownErr(fmt.Errorf("wrapped: %w", context.Canceled)))
	assert.NoError(t, flattenShutdownErr(sse.ErrProviderClosed))
	assert.NoError(t, flattenShutdownErr(fmt.Errorf("wrapped: %w", sse.ErrProviderClosed)))
	assert.Same(t, other, flattenShutdownErr(other))
}

func TestHub_Reset_AfterShutdownIsNoop(t *testing.T) {
	h, err := NewHub(10, nil)
	require.NoError(t, err)
	require.NoError(t, h.Shutdown(context.Background()))
	assert.NoError(t, h.Reset(context.Background()))
}

func TestNewRingIndex_FloorsCapacityAtOne(t *testing.T) {
	for _, capacity := range []int{0, -4} {
		idx := newRingIndex(capacity)
		base := time.Unix(1700000000, 0)
		assert.NotPanics(t, func() {
			idx.put("a", base, nil, nil)
			idx.put("b", base.Add(time.Second), nil, nil)
		})
		assert.Equal(t, -1, idx.firstIndex("a"), "oldest evicted at capacity 1")
		assert.Equal(t, 0, idx.firstIndex("b"))
	}
}

type failingDeadlineWriter struct {
	*httptest.ResponseRecorder
}

func (failingDeadlineWriter) SetWriteDeadline(time.Time) error { return errors.New("deadline refused") }

func TestHandler_WriteDeadlineFailureAnswers500(t *testing.T) {
	h, err := NewHub(10, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Shutdown(context.Background()) })

	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(failingDeadlineWriter{rec}, httptest.NewRequest(http.MethodGet, "/api/v2/events", nil))

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "sse: set write deadline: deadline refused")
	assert.Contains(t, rec.Body.String(), "sse_deadline_failed")
}

func TestHandler_AfterShutdownWritesHeadersAndReturns(t *testing.T) {
	h, err := NewHub(10, nil)
	require.NoError(t, err)
	require.NoError(t, h.Shutdown(context.Background()))

	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/events", nil))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "text/event-stream", rec.Header().Get("Content-Type"))
	assert.Empty(t, rec.Body.String(), "a shut-down hub has no server to write a frame")
}

func TestPromoteResumeHint_NilReplayerIgnoresFromTimestamp(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/v2/events", nil)
	q := url.Values{"from_timestamp": {"2024-01-01T00:00:00Z"}}

	synthesised, replayAll := promoteResumeHint(r, q, nil)

	assert.False(t, synthesised)
	assert.False(t, replayAll)
	assert.Empty(t, r.Header.Get("Last-Event-ID"))
}
